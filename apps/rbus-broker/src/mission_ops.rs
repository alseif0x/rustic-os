// SPDX-License-Identifier: Apache-2.0
//! First-party `mission` `RBus` service (M61 — CoW Mission Sandboxes & Transactional
//! Agent Branches).
//!
//! Coordinates `RusticFS` CoW snapshots, [`crate::branch::BranchManager`] overlays,
//! scoped `ADR-0002` capability grants, per-PID [`crate::app_firewall::AppFirewall`]
//! egress policies, step budgets, and side-by-side visual diffs.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, ParamDesc, ParamType,
    RBusError, ResourceScope, SchemaRegistry, ServiceDesc, SubjectId, Value,
    normalize_workspace_path,
};
use rustic_sdk::vfs::{FileKind, VfsError};

use crate::app_firewall::AppEgressMode;
use crate::branch::{
    BranchState, MISSION_BRANCH_PREFIX, SandboxBranch, StagedOp, path_within_scope,
};
use crate::engine::{
    BOOT_GEN, BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg, sandbox_scope_arg,
};
use crate::mission::{
    CreateMissionParams, DEFAULT_MISSION_STEPS, MAX_MISSION_STEPS, MissionEgressPolicy,
    MissionRecord, MissionState, compute_side_by_side_diff, sanitize_mission_title,
};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the first-party `mission` service schema in `registry`.
pub(crate) fn register_mission_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("mission"),
        version: String::from("0.1.0"),
        description: String::from(
            "CoW mission sandboxes binding RusticFS branches, ADR-0002 grants, egress rules, and step budgets",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("create"),
                description: String::from(
                    "Create an isolated CoW mission sandbox with base snapshot, branch, grants, egress policy, and step budget",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("title", ParamType::Str, true, "Human-readable mission title"),
                    p(
                        "subject_pid",
                        ParamType::U64,
                        false,
                        "Bound Ring-3 subject PID (defaults to caller PID; non-admin must match caller)",
                    ),
                    p(
                        "scope",
                        ParamType::Str,
                        false,
                        "Workspace scope prefix (default /work)",
                    ),
                    p(
                        "max_steps",
                        ParamType::U64,
                        false,
                        "Maximum staged mutation steps (1..=64, default 16)",
                    ),
                    p(
                        "ttl_ticks",
                        ParamType::U64,
                        false,
                        "Optional mission TTL in monotonic ticks",
                    ),
                    p(
                        "egress_policy",
                        ParamType::Str,
                        false,
                        "Per-subject egress rule: deny (default) or allow_host",
                    ),
                    p(
                        "egress_host",
                        ParamType::Str,
                        false,
                        "Allowed destination host when egress_policy=allow_host",
                    ),
                    p(
                        "egress_port",
                        ParamType::U64,
                        false,
                        "Allowed destination port (0 = any) when egress_policy=allow_host",
                    ),
                    p(
                        "grant_write",
                        ParamType::Bool,
                        false,
                        "Admin only: include ActionMask::WRITE in issued workspace grant",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List active, merged, and rolled-back CoW missions with step usage and conflict counts",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("step"),
                description: String::from(
                    "Execute a bounded write/delete/read step inside a mission's CoW sandbox branch",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("mission_id", ParamType::U64, true, "Target mission ID"),
                    p("op", ParamType::Str, true, "Step operation: write, delete, or read"),
                    p("path", ParamType::Str, true, "Absolute workspace path within mission scope"),
                    p("content", ParamType::Str, false, "UTF-8 payload for op=write"),
                ],
            },
            ActionDesc {
                name: String::from("diff"),
                description: String::from(
                    "Compute file-level and line-by-line side-by-side visual diff for a mission or branch",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Mission ID to inspect"),
                    p(
                        "branch",
                        ParamType::Str,
                        false,
                        "Optional standalone branch name when mission_id is omitted",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("merge"),
                description: String::from(
                    "Admin: atomically merge a clean mission branch with pre-merge CoW snapshot and revoke ephemeral grants",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![p("mission_id", ParamType::U64, true, "Mission ID to merge")],
            },
            ActionDesc {
                name: String::from("rollback"),
                description: String::from(
                    "Admin: 1-click rollback (discard open branch or CoW-restore merged mission snapshot) and revoke grants",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![p("mission_id", ParamType::U64, true, "Mission ID to roll back")],
            },
        ],
    });
}

fn ensure_parent_dirs<F: BrokerFs>(fs: &mut F, norm_path: &str) {
    let mut parts = Vec::new();
    for seg in norm_path.split('/').filter(|s| !s.is_empty()) {
        parts.push(seg);
    }
    if parts.len() <= 1 {
        return;
    }
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        let _ = fs.mkdir(&cur);
    }
}

/// Refuses a caller-chosen branch name that could pass for the branch of a mission.
pub(crate) fn refuse_mission_name(branch: &str) -> Result<(), ExecFailure> {
    if branch.starts_with(MISSION_BRANCH_PREFIX) {
        return Err(ExecFailure::with_detail(
            RBusError::Denied,
            "reserved_branch_name",
        ));
    }
    Ok(())
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// The branch of `mission`, provided it really is the one created for it.
    fn mission_branch(&self, mission: &MissionRecord) -> Result<&SandboxBranch, ExecFailure> {
        let branch = self
            .branches
            .get(&mission.branch_name)
            .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?;
        if branch.owner != mission.subject || branch.scope_prefix != mission.scope {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "mission_branch_mismatch",
            ));
        }
        Ok(branch)
    }

    pub(crate) fn exec_mission_create(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_title = require_str_arg(req, "title")?;
        let title = sanitize_mission_title(raw_title).map_err(ExecFailure::from_err)?;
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
        if scope == "/vault" || scope.starts_with("/vault/") {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "vault_scope_forbidden",
            ));
        }

        let max_steps = req
            .arg("max_steps")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_MISSION_STEPS);
        if max_steps == 0 || max_steps > MAX_MISSION_STEPS {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_max_steps",
            ));
        }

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

        let id = self.missions.alloc_id();
        let branch_name = format!("mission-{id}");
        let display_branch = format!("mission/{id}");
        let base_snapshot = format!("mission-base-{id}");

        self.fs
            .snap_create("/", &base_snapshot)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;

        if let Err(err) = self.branches.create(
            &branch_name,
            target_subject,
            self.max_open_branches(target_subject),
            &scope,
            base_snapshot.clone(),
            tick,
        ) {
            let _ = self.fs.snap_delete("/", &base_snapshot);
            return Err(ExecFailure::from_err(err));
        }

        // Admin-created missions mint scoped ADR-0002 grants bound to the CoW base snapshot
        // and apply the per-PID egress policy immediately. Unprivileged callers never escalate.
        let mut grant_ids = Vec::new();
        if caller.is_admin {
            let grant_write = req
                .arg("grant_write")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut ws_actions = ActionMask::READ | ActionMask::SNAPSHOT;
            if grant_write {
                ws_actions |= ActionMask::WRITE;
            }
            if let Ok(ws_scope) = ResourceScope::workspace(&scope) {
                let gid = self.authority.issue_grant(
                    target_subject,
                    ws_scope,
                    ws_actions,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    expires_tick,
                    Some(base_snapshot.clone()),
                );
                grant_ids.push(gid);
            }
            if let Ok(m_scope) = ResourceScope::service("mission") {
                let gid = self.authority.issue_grant(
                    target_subject,
                    m_scope,
                    ActionMask::READ | ActionMask::SNAPSHOT,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    expires_tick,
                    Some(base_snapshot.clone()),
                );
                grant_ids.push(gid);
            }
            if let Ok(br_scope) = ResourceScope::service("branch") {
                let gid = self.authority.issue_grant(
                    target_subject,
                    br_scope,
                    ActionMask::READ | ActionMask::SNAPSHOT,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    expires_tick,
                    Some(base_snapshot.clone()),
                );
                grant_ids.push(gid);
            }
        }

        let prev_fw = if apply_fw {
            self.app_firewall.pid_policy(target_pid)
        } else {
            None
        };
        let egress_applied = if apply_fw {
            let fw_mode = match &egress_policy {
                MissionEgressPolicy::Deny => AppEgressMode::Deny,
                MissionEgressPolicy::AllowHost { host, port } => AppEgressMode::AllowHost {
                    host: host.clone(),
                    port: *port,
                },
            };
            self.app_firewall
                .set_pid_policy(target_pid, fw_mode)
                .is_ok()
        } else {
            false
        };

        let grant_id_vals: Vec<Value> = grant_ids.iter().map(|g| Value::U64(g.raw())).collect();
        let egress_str = egress_policy.as_str();
        let egress_host = String::from(egress_policy.host());
        let egress_port = u64::from(egress_policy.port());

        if let Err(err) = self.missions.insert(CreateMissionParams {
            id,
            title: title.clone(),
            branch_name: branch_name.clone(),
            display_branch: display_branch.clone(),
            subject: target_subject,
            scope: scope.clone(),
            base_snapshot: base_snapshot.clone(),
            grant_ids: grant_ids.clone(),
            egress_policy,
            egress_applied,
            max_steps,
            created_tick: tick,
            expires_tick,
        }) {
            let _ = self.branches.discard(&branch_name, caller.subject, true);
            let _ = self.fs.snap_delete("/", &base_snapshot);
            for gid in grant_ids {
                let _ = self.revoke_grant(gid, tick);
            }
            if egress_applied {
                self.app_firewall.restore_pid_policy(target_pid, prev_fw);
            }
            return Err(ExecFailure::from_err(err));
        }

        self.workflows.push_event(
            target_subject,
            "mission_create",
            &display_branch,
            &scope,
            &format!("pid={target_pid} max_steps={max_steps} egress={egress_str}"),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(id)),
            (String::from("title"), Value::Str(title)),
            (String::from("branch"), Value::Str(branch_name)),
            (String::from("display_branch"), Value::Str(display_branch)),
            (String::from("subject_pid"), Value::U64(target_pid)),
            (String::from("scope"), Value::Str(scope.clone())),
            (String::from("base_snapshot"), Value::Str(base_snapshot)),
            (String::from("max_steps"), Value::U64(max_steps)),
            (String::from("steps_used"), Value::U64(0)),
            (
                String::from("egress_policy"),
                Value::Str(String::from(egress_str)),
            ),
            (String::from("egress_host"), Value::Str(egress_host)),
            (String::from("egress_port"), Value::U64(egress_port)),
            (String::from("grant_ids"), Value::List(grant_id_vals)),
        ]);
        Ok((None, payload, format!("mission/{id}")))
    }

    pub(crate) fn exec_mission_list(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mut staged_paths = Vec::new();
        for m in self.missions.all() {
            if let Ok(br) = self.mission_branch(m) {
                for p in br.staged.keys() {
                    staged_paths.push(p.clone());
                }
            }
        }
        for p in staged_paths {
            let _ = self.live_file_version(&p);
        }

        let mut items = Vec::with_capacity(self.missions.all().len());
        let visible = |m: &&MissionRecord| caller.is_admin || m.subject == caller.subject;
        for m in self.missions.all().iter().filter(visible) {
            let (changes, conflicts) = if let Ok(br) = self.mission_branch(m) {
                let chg = br.staged.len() as u64;
                let conf = br
                    .staged
                    .iter()
                    .filter(|(p, e)| {
                        self.versions.get(p.as_str()).copied().unwrap_or(0) != e.base_version
                    })
                    .count() as u64;
                (chg, conf)
            } else {
                (0, 0)
            };
            let active_grants = m
                .grant_ids
                .iter()
                .filter(|gid| {
                    self.authority
                        .list_grants()
                        .iter()
                        .any(|g| g.id == **gid && !g.revoked)
                })
                .count() as u64;

            items.push(Value::Map(vec![
                (String::from("mission_id"), Value::U64(m.id)),
                (String::from("title"), Value::Str(m.title.clone())),
                (String::from("branch"), Value::Str(m.branch_name.clone())),
                (
                    String::from("display_branch"),
                    Value::Str(m.display_branch.clone()),
                ),
                (String::from("subject_pid"), Value::U64(m.subject.pid)),
                (String::from("scope"), Value::Str(m.scope.clone())),
                (
                    String::from("state"),
                    Value::Str(String::from(m.state.as_str())),
                ),
                (
                    String::from("base_snapshot"),
                    Value::Str(m.base_snapshot.clone()),
                ),
                (
                    String::from("merge_snapshot"),
                    Value::Str(String::from(m.state.merge_snapshot())),
                ),
                (String::from("steps_used"), Value::U64(m.steps_used)),
                (String::from("max_steps"), Value::U64(m.max_steps)),
                (String::from("changes"), Value::U64(changes)),
                (String::from("conflicts"), Value::U64(conflicts)),
                (
                    String::from("egress_policy"),
                    Value::Str(String::from(m.egress_policy.as_str())),
                ),
                (
                    String::from("egress_host"),
                    Value::Str(String::from(m.egress_policy.host())),
                ),
                (
                    String::from("egress_port"),
                    Value::U64(u64::from(m.egress_policy.port())),
                ),
                (String::from("active_grants"), Value::U64(active_grants)),
            ]));
        }

        let payload = Value::Map(vec![(String::from("missions"), Value::List(items))]);
        Ok((None, payload, String::from("service:mission")))
    }

    pub(crate) fn exec_mission_step(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission_id = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_mission_id"))?;
        let op = require_str_arg(req, "op")?;
        let raw_path = require_str_arg(req, "path")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;

        if op == "read" {
            let mission = self.missions.get(mission_id).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
            })?;
            if !caller.is_admin && mission.subject != caller.subject {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "mission_subject_mismatch",
                ));
            }
            if !path_within_scope(&norm, &mission.scope) {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "path_outside_mission_scope",
                ));
            }
            let branch_name = self.mission_branch(mission)?.name.clone();
            let (source, bytes) = match self
                .branches
                .read_overlay(&branch_name, caller.subject, true, &norm)
                .map_err(ExecFailure::from_err)?
            {
                Some(Some(staged)) => ("staged", staged.to_vec()),
                Some(None) => {
                    return Err(ExecFailure::simple(RBusError::NotFound, "staged_deleted"));
                }
                None => (
                    "live",
                    self.fs
                        .read_file(&norm)
                        .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?,
                ),
            };
            let content = match String::from_utf8(bytes) {
                Ok(s) => Value::Str(s),
                Err(e) => Value::Bytes(e.into_bytes()),
            };
            let payload = Value::Map(vec![
                (String::from("mission_id"), Value::U64(mission_id)),
                (String::from("branch"), Value::Str(branch_name)),
                (String::from("path"), Value::Str(norm.clone())),
                (String::from("source"), Value::Str(String::from(source))),
                (String::from("content"), content),
            ]);
            return Ok((None, payload, norm));
        }

        let (branch_name, scope) = {
            let m = self
                .missions
                .check_step_budget(mission_id, caller.subject, caller.is_admin, tick)
                .map_err(|(err, detail)| ExecFailure::with_detail(err, detail))?;
            (self.mission_branch(m)?.name.clone(), m.scope.clone())
        };
        if !path_within_scope(&norm, &scope) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "path_outside_mission_scope",
            ));
        }

        let live_ver = self.live_file_version(&norm);
        let (staged_count, summary) = match op {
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
                let count = self
                    .branches
                    .stage_write(&branch_name, caller.subject, true, &norm, data, live_ver)
                    .map_err(ExecFailure::from_err)?;
                (count, format!("write {norm} ({len}B)"))
            }
            "delete" => {
                let count = self
                    .branches
                    .stage_delete(&branch_name, caller.subject, true, &norm, live_ver)
                    .map_err(ExecFailure::from_err)?;
                (count, format!("delete {norm}"))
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
            .record_step(mission_id, summary)
            .unwrap_or((1, 1));
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission_id)),
            (String::from("branch"), Value::Str(branch_name)),
            (String::from("op"), Value::Str(String::from(op))),
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("steps_used"), Value::U64(steps_used)),
            (String::from("max_steps"), Value::U64(max_steps)),
            (
                String::from("remaining_steps"),
                Value::U64(max_steps.saturating_sub(steps_used)),
            ),
            (
                String::from("staged_count"),
                Value::U64(staged_count as u64),
            ),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_mission_diff(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let req_mission_id = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
        let (mission_id, branch_name, display_branch, title, state_str, steps_used, max_steps) =
            if req_mission_id > 0 {
                let m = self.missions.get(req_mission_id).ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
                })?;
                (
                    m.id,
                    self.mission_branch(m)?.name.clone(),
                    m.display_branch.clone(),
                    m.title.clone(),
                    String::from(m.state.as_str()),
                    m.steps_used,
                    m.max_steps,
                )
            } else if let Some(br_name) = optional_str_arg(req, "branch")? {
                if let Some(m) = self.missions.find_by_branch(br_name) {
                    (
                        m.id,
                        self.mission_branch(m)?.name.clone(),
                        m.display_branch.clone(),
                        m.title.clone(),
                        String::from(m.state.as_str()),
                        m.steps_used,
                        m.max_steps,
                    )
                } else {
                    let br = self
                        .branches
                        .get(br_name)
                        .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?;
                    (
                        0,
                        br.name.clone(),
                        br.name.clone(),
                        br.name.clone(),
                        String::from(br.state.as_str()),
                        br.staged.len() as u64,
                        br.staged.len().max(1) as u64,
                    )
                }
            } else {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_mission_id_or_branch",
                ));
            };

        let staged_items: Vec<(String, StagedOp, u64)> = self
            .branches
            .get(&branch_name)
            .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?
            .staged
            .iter()
            .map(|(p, e)| (p.clone(), e.op.clone(), e.base_version))
            .collect();

        let mut total_conflicts = 0u64;
        let mut files = Vec::with_capacity(staged_items.len());
        for (path, op, base_version) in staged_items {
            let live_version = self.live_file_version(&path);
            let conflict = live_version != base_version;
            if conflict {
                total_conflicts += 1;
            }
            let exists_live = matches!(self.fs.stat(&path), Ok(st) if st.kind == FileKind::File);
            let live_text = if exists_live {
                match self.fs.read_file(&path) {
                    Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                    Err(_) => String::new(),
                }
            } else {
                String::new()
            };
            let (kind, staged_text) = match op {
                StagedOp::Write(data) => {
                    let kind = if exists_live { "modified" } else { "added" };
                    (kind, String::from_utf8_lossy(&data).into_owned())
                }
                StagedOp::Delete => ("deleted", String::new()),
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
                (String::from("path"), Value::Str(path)),
                (String::from("kind"), Value::Str(String::from(kind))),
                (String::from("conflict"), Value::Bool(conflict)),
                (String::from("base_version"), Value::U64(base_version)),
                (String::from("live_version"), Value::U64(live_version)),
                (String::from("added_lines"), Value::U64(sbs.added_lines)),
                (String::from("removed_lines"), Value::U64(sbs.removed_lines)),
                (String::from("truncated"), Value::Bool(sbs.truncated)),
                (String::from("rows"), Value::List(row_vals)),
            ]));
        }

        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission_id)),
            (String::from("branch"), Value::Str(branch_name)),
            (
                String::from("display_branch"),
                Value::Str(display_branch.clone()),
            ),
            (String::from("title"), Value::Str(title)),
            (String::from("state"), Value::Str(state_str)),
            (String::from("steps_used"), Value::U64(steps_used)),
            (String::from("max_steps"), Value::U64(max_steps)),
            (String::from("conflicts"), Value::U64(total_conflicts)),
            (String::from("files"), Value::List(files)),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_merge(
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
        let mission_id = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_mission_id"))?;
        let (branch_name, display_branch, scope, grant_ids, subject_pid, egress_applied) = {
            let m = self.missions.get(mission_id).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
            })?;
            if !matches!(m.state, MissionState::Open) {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "mission_not_open",
                ));
            }
            (
                self.mission_branch(m)?.name.clone(),
                m.display_branch.clone(),
                m.scope.clone(),
                m.grant_ids.clone(),
                m.subject.pid,
                m.egress_applied,
            )
        };

        let Some(branch) = self.branches.get(&branch_name) else {
            return Err(ExecFailure::from_err(RBusError::NotFound));
        };
        if !matches!(branch.state, BranchState::Open) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "branch_not_open",
            ));
        }
        let ops: Vec<(String, StagedOp, u64)> = branch
            .staged
            .iter()
            .map(|(p, e)| (p.clone(), e.op.clone(), e.base_version))
            .collect();

        // 1. Optimistic conflict verification before mutating live RusticFS.
        let mut conflicted = Vec::new();
        for (path, _, base_ver) in &ops {
            if self.live_file_version(path) != *base_ver {
                conflicted.push(Value::Str(path.clone()));
            }
        }
        if !conflicted.is_empty() {
            return Err(ExecFailure {
                error: RBusError::Conflict,
                detail: "mission_merge_conflict",
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mission_id)),
                    (String::from("conflicts"), Value::List(conflicted)),
                ]),
            });
        }

        // 2. Capture atomic pre-merge CoW snapshot for instant 1-click rollback.
        let merge_snap = format!("mission-merge-{mission_id}-{tick}");
        self.fs
            .snap_create("/", &merge_snap)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;

        // 3. Apply all staged writes/deletes with automatic CoW rollback on any I/O failure.
        let mut applied = 0u64;
        for (path, op, _) in &ops {
            let res = match op {
                StagedOp::Write(data) => {
                    ensure_parent_dirs(&mut self.fs, path);
                    self.fs.write_file(path, data, false)
                }
                StagedOp::Delete => match self.fs.unlink(path) {
                    Ok(()) | Err(VfsError::NotFound) => Ok(()),
                    Err(e) => Err(e),
                },
            };
            if let Err(err) = res {
                let _ = self.fs.snap_rollback("/", &merge_snap);
                self.versions.clear();
                return Err(ExecFailure::from_err(map_vfs_error(err)));
            }
            applied += 1;
        }

        // 4. Advance optimistic versions and incrementally refresh WorkspaceIndex.
        for (path, op, _) in &ops {
            match op {
                StagedOp::Write(data) => {
                    let next_ver = self
                        .versions
                        .get(path)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1);
                    self.versions.insert(path.clone(), next_ver);
                    self.index.upsert(path, data);
                }
                StagedOp::Delete => {
                    self.versions.remove(path);
                    self.index.remove(path);
                }
            }
        }

        self.branches
            .mark_merged(&branch_name, merge_snap.clone())
            .map_err(ExecFailure::from_err)?;

        // 5. Atomically revoke all ephemeral mission grants and lock down subject egress.
        let mut revoked_grants = 0u64;
        for gid in grant_ids {
            if self.revoke_grant(gid, tick).is_ok() {
                revoked_grants += 1;
            }
        }
        if egress_applied {
            let _ = self
                .app_firewall
                .set_pid_policy(subject_pid, AppEgressMode::Deny);
        }

        if let Some(m) = self.missions.get_mut(mission_id) {
            m.state = MissionState::Merged {
                merge_snapshot: merge_snap.clone(),
            };
        }

        self.workflows.push_event(
            SubjectId::new(BOOT_GEN, subject_pid),
            "mission_merge",
            &display_branch,
            &scope,
            &format!("applied={applied} snap={merge_snap} revoked={revoked_grants}"),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission_id)),
            (String::from("branch"), Value::Str(branch_name)),
            (String::from("applied"), Value::U64(applied)),
            (String::from("merge_snapshot"), Value::Str(merge_snap)),
            (String::from("revoked_grants"), Value::U64(revoked_grants)),
            (String::from("state"), Value::Str(String::from("merged"))),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_rollback(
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
        let mission_id = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_mission_id"))?;

        let (branch_name, display_branch, scope, state, grant_ids, subject_pid, egress_applied) = {
            let m = self.missions.get(mission_id).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
            })?;
            (
                m.branch_name.clone(),
                m.display_branch.clone(),
                m.scope.clone(),
                m.state.clone(),
                m.grant_ids.clone(),
                m.subject.pid,
                m.egress_applied,
            )
        };

        let own_branch = self
            .missions
            .get(mission_id)
            .is_some_and(|m| self.mission_branch(m).is_ok());
        let (mode, restored_snapshot) = match state {
            MissionState::Open => {
                if own_branch {
                    let _ = self.branches.discard(&branch_name, caller.subject, true);
                }
                ("discarded_open", String::new())
            }
            MissionState::Merged { merge_snapshot } => {
                self.fs
                    .snap_rollback("/", &merge_snapshot)
                    .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
                self.versions.clear();
                let _ = self.rebuild_index_under(&scope);
                ("cow_rollback", merge_snapshot)
            }
            MissionState::RolledBack => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "mission_already_rolled_back",
                ));
            }
        };

        let mut revoked_grants = 0u64;
        for gid in grant_ids {
            if self.revoke_grant(gid, tick).is_ok() {
                revoked_grants += 1;
            }
        }
        if egress_applied {
            let _ = self
                .app_firewall
                .set_pid_policy(subject_pid, AppEgressMode::Deny);
        }
        if let Some(m) = self.missions.get_mut(mission_id) {
            m.state = MissionState::RolledBack;
        }

        self.workflows.push_event(
            SubjectId::new(BOOT_GEN, subject_pid),
            "mission_rollback",
            &display_branch,
            &scope,
            &format!("mode={mode} snap={restored_snapshot} revoked={revoked_grants}"),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission_id)),
            (String::from("mode"), Value::Str(String::from(mode))),
            (
                String::from("restored_snapshot"),
                Value::Str(restored_snapshot),
            ),
            (String::from("revoked_grants"), Value::U64(revoked_grants)),
            (
                String::from("state"),
                Value::Str(String::from("rolled_back")),
            ),
        ]);
        Ok((None, payload, display_branch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 2),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 22),
        is_admin: false,
    };

    fn call(service: &str, action: &str, args: Vec<(&str, Value)>) -> CallRequest {
        CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: format!("service:{service}"),
            args: args
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn mission_lifecycle_budget_diff_merge_and_cow_rollback() {
        let mut fs = MockFs::new();
        fs.seed_file("/work/app.rs", b"fn main() {\n    let v = 1;\n}\n");
        let mut engine = BrokerEngine::new(fs);

        // 1. Admin creates mission for AGENT (PID 22) with max_steps=2 and allow_host egress.
        let created = engine.handle_call(
            ADMIN,
            &call(
                "mission",
                "create",
                vec![
                    ("title", Value::Str(String::from("Fix parser"))),
                    ("subject_pid", Value::U64(22)),
                    ("scope", Value::Str(String::from("/work"))),
                    ("max_steps", Value::U64(2)),
                    ("egress_policy", Value::Str(String::from("allow_host"))),
                    ("egress_host", Value::Str(String::from("api.example.test"))),
                    ("egress_port", Value::U64(443)),
                ],
            ),
            10,
        );
        assert_eq!(created.status, Ok(()));
        let mid = created
            .payload
            .get("mission_id")
            .and_then(Value::as_u64)
            .unwrap();
        assert_eq!(mid, 1);
        assert_eq!(
            created
                .payload
                .get("display_branch")
                .and_then(Value::as_str),
            Some("mission/1")
        );
        // AGENT received scoped grants automatically and allowed host egress.
        assert!(
            engine
                .app_firewall
                .check_egress(22, "https", "api.example.test", 443)
                .is_ok()
        );
        assert!(
            engine
                .app_firewall
                .check_egress(22, "https", "evil.example.test", 443)
                .is_err()
        );

        // 2. AGENT stages two edits inside mission/1 (live /work/app.rs untouched).
        let step1 = engine.handle_call(
            AGENT,
            &call(
                "mission",
                "step",
                vec![
                    ("mission_id", Value::U64(mid)),
                    ("op", Value::Str(String::from("write"))),
                    ("path", Value::Str(String::from("/work/app.rs"))),
                    (
                        "content",
                        Value::Str(String::from("fn main() {\n    let v = 2;\n}\n")),
                    ),
                ],
            ),
            11,
        );
        assert_eq!(step1.status, Ok(()));
        assert_eq!(
            step1.payload.get("remaining_steps").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            engine.fs().files.get("/work/app.rs").unwrap().as_slice(),
            b"fn main() {\n    let v = 1;\n}\n"
        );

        // Out-of-scope write rejected without burning budget.
        let oos = engine.handle_call(
            AGENT,
            &call(
                "mission",
                "step",
                vec![
                    ("mission_id", Value::U64(mid)),
                    ("op", Value::Str(String::from("write"))),
                    ("path", Value::Str(String::from("/etc/passwd"))),
                    ("content", Value::Str(String::from("nope"))),
                ],
            ),
            12,
        );
        assert_eq!(oos.status, Err(RBusError::Denied));

        let step2 = engine.handle_call(
            AGENT,
            &call(
                "mission",
                "step",
                vec![
                    ("mission_id", Value::U64(mid)),
                    ("op", Value::Str(String::from("write"))),
                    ("path", Value::Str(String::from("/work/notes.txt"))),
                    ("content", Value::Str(String::from("reviewed\n"))),
                ],
            ),
            13,
        );
        assert_eq!(step2.status, Ok(()));
        assert_eq!(
            step2.payload.get("remaining_steps").and_then(Value::as_u64),
            Some(0)
        );

        // 3rd step hits strict mission step budget!
        let step3 = engine.handle_call(
            AGENT,
            &call(
                "mission",
                "step",
                vec![
                    ("mission_id", Value::U64(mid)),
                    ("op", Value::Str(String::from("write"))),
                    ("path", Value::Str(String::from("/work/extra.txt"))),
                    ("content", Value::Str(String::from("over budget"))),
                ],
            ),
            14,
        );
        assert_eq!(step3.status, Err(RBusError::Full));
        assert_eq!(
            step3.payload.get("error").and_then(Value::as_str),
            Some("mission_budget_exceeded")
        );

        // 3. Side-by-side visual diff shows exact changed line in /work/app.rs and added /work/notes.txt.
        let diff = engine.handle_call(
            ADMIN,
            &call("mission", "diff", vec![("mission_id", Value::U64(mid))]),
            15,
        );
        assert_eq!(diff.status, Ok(()));
        let files = diff.payload.get("files").and_then(Value::as_list).unwrap();
        assert_eq!(files.len(), 2);
        let app_rows = files[0].get("rows").and_then(Value::as_list).unwrap();
        assert!(app_rows.iter().any(|r| {
            r.get("kind").and_then(Value::as_str) == Some("chg")
                && r.get("left").and_then(Value::as_str) == Some("    let v = 1;")
                && r.get("right").and_then(Value::as_str) == Some("    let v = 2;")
        }));

        // 4. Non-admin cannot merge; Admin merges atomically and revokes ephemeral grants + egress.
        let unauth_merge = engine.handle_call(
            AGENT,
            &call("mission", "merge", vec![("mission_id", Value::U64(mid))]),
            16,
        );
        assert_eq!(unauth_merge.status, Err(RBusError::Denied));

        let merged = engine.handle_call(
            ADMIN,
            &call("mission", "merge", vec![("mission_id", Value::U64(mid))]),
            17,
        );
        assert_eq!(merged.status, Ok(()));
        assert_eq!(
            merged.payload.get("applied").and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            merged.payload.get("revoked_grants").and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            engine.fs().files.get("/work/app.rs").unwrap().as_slice(),
            b"fn main() {\n    let v = 2;\n}\n"
        );
        assert_eq!(
            engine.fs().files.get("/work/notes.txt").unwrap().as_slice(),
            b"reviewed\n"
        );
        // Egress locked back down to deny and ephemeral grants revoked!
        assert!(
            engine
                .app_firewall
                .check_egress(22, "https", "api.example.test", 443)
                .is_err()
        );
        let denied_after_merge =
            engine.handle_call(AGENT, &call("mission", "list", Vec::new()), 18);
        assert_eq!(denied_after_merge.status, Err(RBusError::Revoked));

        // 5. 1-click CoW rollback restores /work/app.rs byte-for-byte and removes /work/notes.txt!
        let rolled = engine.handle_call(
            ADMIN,
            &call("mission", "rollback", vec![("mission_id", Value::U64(mid))]),
            19,
        );
        assert_eq!(rolled.status, Ok(()));
        assert_eq!(
            rolled.payload.get("mode").and_then(Value::as_str),
            Some("cow_rollback")
        );
        assert_eq!(
            engine.fs().files.get("/work/app.rs").unwrap().as_slice(),
            b"fn main() {\n    let v = 1;\n}\n"
        );
        assert!(!engine.fs().files.contains_key("/work/notes.txt"));
    }
}
