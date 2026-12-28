// SPDX-License-Identifier: Apache-2.0
//! First-party `run.*` `RBus` service handlers for isolated mission execution,
//! supervisor spawn/bind/kill/complete orchestration, bounded output capture,
//! and automatic `StagedStop` confirmation.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    DEFAULT_RUN_OUTPUT_SLICE_BYTES, MAX_RUN_OUTPUT_SLICE_BYTES, NewRunParams, RUN_TICKS_PER_SEC,
    RUN_WAIT_MAX_WAIT_S, RunError, RunKind, RunRecord, RunState, path_within_scope,
    resolve_run_entry,
};
use rustic_rbus::{AuditOutcome, CallRequest, RBusError, Value};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};
use crate::mission::{MissionState, mission_vfs_path};
use crate::run_schema::{encode_pending_kill, encode_run_summary, encode_run_wait_snapshot};

pub(crate) const fn map_run_error(err: RunError) -> RBusError {
    match err {
        RunError::RunNotFound => RBusError::NotFound,
        RunError::NotOwner | RunError::NotBoundWorker | RunError::EntryOutsideScope => {
            RBusError::Denied
        }
        RunError::TooManyMissionRuns
        | RunError::TooManyGlobalRuns
        | RunError::OutputFull
        | RunError::TableFull => RBusError::Full,
        RunError::WorkerAlreadyBound => RBusError::Conflict,
        RunError::InvalidKind
        | RunError::InvalidScope
        | RunError::InvalidEntry
        | RunError::InvalidArgs
        | RunError::InvalidTimeout
        | RunError::InvalidState => RBusError::Invalid,
    }
}

fn require_u64_id(req: &CallRequest, key: &str, detail: &'static str) -> Result<u64, ExecFailure> {
    req.arg(key)
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, detail))
}

fn parse_run_args(req: &CallRequest) -> Result<Vec<String>, ExecFailure> {
    match req.arg("args") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_run_args",
                    ));
                };
                out.push(String::from(s));
            }
            Ok(out)
        }
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_run_args",
        )),
    }
}

fn parse_optional_timeout_s(req: &CallRequest) -> Result<Option<u64>, ExecFailure> {
    match req.arg("timeout_s") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(n)) => Ok(Some(*n)),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_run_timeout",
        )),
    }
}

fn parse_slice_window(req: &CallRequest) -> Result<(usize, usize), ExecFailure> {
    let offset = match req.arg("offset") {
        None | Some(Value::Null) => 0usize,
        Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(usize::MAX),
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_offset",
            ));
        }
    };
    let max_bytes = match req.arg("max_bytes") {
        None | Some(Value::Null) => DEFAULT_RUN_OUTPUT_SLICE_BYTES,
        Some(Value::U64(n)) => usize::try_from(*n)
            .unwrap_or(MAX_RUN_OUTPUT_SLICE_BYTES)
            .min(MAX_RUN_OUTPUT_SLICE_BYTES),
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_max_bytes",
            ));
        }
    };
    Ok((offset, max_bytes))
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_run_action(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        match req.action.as_str() {
            "start" => self.exec_run_start(caller, req, tick),
            "wait" => self.exec_run_wait(caller, req),
            "cancel" => self.exec_run_cancel(caller, req, tick),
            "output" => self.exec_run_output(caller, req),
            "list" => self.exec_run_list(caller, req),
            "append_output" => self.exec_run_append_output(caller, req),
            "poll_spawn" => self.exec_run_poll_spawn(caller, tick),
            "bind_worker" => self.exec_run_bind_worker(caller, req, tick),
            "poll_kills" => self.exec_run_poll_kills(caller, tick),
            "complete" => self.exec_run_complete(caller, req, tick),
            _ => Err(ExecFailure::simple(RBusError::NotFound, "unknown_action")),
        }
    }

    fn exec_run_start(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin && self.agent_sessions.is_subject_stopping(caller.subject) {
            return Err(ExecFailure::with_detail(
                RBusError::Revoked,
                "agent_session_stopping",
            ));
        }
        let mission_id = require_u64_id(req, "mission_id", "missing_mission_id")?;
        let mission =
            self.missions.get(mission_id).cloned().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
            })?;
        self.check_mission_ownership(caller, &mission)?;
        if !matches!(mission.state, MissionState::Open) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_open",
            ));
        }
        if mission.is_expired(tick) {
            return Err(ExecFailure::with_detail(
                RBusError::Expired,
                "mission_expired",
            ));
        }

        let caller_sid = self.active_agent_session_id(caller.subject);
        if let Some(sid) = caller_sid
            && self
                .agent_sessions
                .get(sid)
                .is_none_or(|s| !s.is_active() || s.is_expired_at(tick))
        {
            return Err(ExecFailure::with_detail(
                RBusError::Revoked,
                "agent_session_inactive",
            ));
        }
        let bound_session_id = if caller.is_admin {
            mission.session_id
        } else {
            caller_sid
        };
        if let Some(sid) = bound_session_id
            && self
                .agent_sessions
                .get(sid)
                .is_none_or(|s| !s.is_active() || s.is_expired_at(tick))
        {
            return Err(ExecFailure::with_detail(
                RBusError::Revoked,
                "agent_session_inactive",
            ));
        }

        let raw_kind = require_str_arg(req, "kind")?;
        let kind = RunKind::parse(raw_kind).ok_or_else(|| {
            ExecFailure::with_detail(RBusError::Invalid, RunError::InvalidKind.as_str())
        })?;
        let raw_entry = require_str_arg(req, "entry")?;
        let args = parse_run_args(req)?;
        let timeout_s = parse_optional_timeout_s(req)?;

        // For native ELF runs, capture the exact VFS path and verified `Stat.generation`
        // at enqueue time so `run.poll_spawn` and `run.bind_worker` close the post-approval
        // TOCTOU window if the ELF is modified or removed before spawn/bind!
        let (expected_elf_path, expected_elf_generation) = if kind == RunKind::Elf {
            let resolved = resolve_run_entry(RunKind::Elf, &mission.scope, raw_entry)
                .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;
            let vfs_path = if path_within_scope(&resolved, &mission.scope) {
                mission_vfs_path(mission.branch_id, &mission.scope, &resolved)
                    .unwrap_or_else(|_| resolved.clone())
            } else {
                resolved
            };
            let generation = match self.fs.stat(&vfs_path) {
                Ok(st) => st.generation,
                Err(_) => 0,
            };
            (Some(vfs_path), Some(generation))
        } else {
            (None, None)
        };

        let rec = self
            .runs
            .enqueue(NewRunParams {
                mission_id: mission.id,
                branch_id: mission.branch_id,
                mission_scope: mission.scope.clone(),
                owner: caller.subject,
                session_id: bound_session_id,
                kind,
                entry: String::from(raw_entry),
                args,
                timeout_s,
                created_tick: tick,
                expected_elf_path,
                expected_elf_generation,
            })
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?
            .clone();

        if let Some(sid) = rec.session_id {
            let _ = self.agent_sessions.register_run(sid, rec.id);
        }

        let args_val: Vec<Value> = rec.args.iter().cloned().map(Value::Str).collect();
        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(rec.id)),
            (String::from("mission_id"), Value::U64(rec.mission_id)),
            (String::from("branch_id"), Value::U64(rec.branch_id)),
            (
                String::from("mission_scope"),
                Value::Str(rec.mission_scope.clone()),
            ),
            (
                String::from("kind"),
                Value::Str(String::from(rec.kind.as_str())),
            ),
            (String::from("entry"), Value::Str(rec.entry.clone())),
            (String::from("args"), Value::List(args_val)),
            (String::from("timeout_s"), Value::U64(rec.timeout_s)),
            (
                String::from("state"),
                Value::Str(String::from(rec.state.as_str())),
            ),
            (String::from("created_tick"), Value::U64(rec.created_tick)),
        ]);
        let res = format!("run/{}:mission/{}:{}", rec.id, rec.mission_id, rec.entry);
        Ok((None, payload, res))
    }

    fn exec_run_wait(
        &self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let run_id = require_u64_id(req, "run_id", "missing_run_id")?;
        let max_wait_s = match req.arg("max_wait_s") {
            None | Some(Value::Null) => RUN_WAIT_MAX_WAIT_S,
            Some(Value::U64(n)) => (*n).clamp(1, RUN_WAIT_MAX_WAIT_S),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_max_wait_s",
                ));
            }
        };
        let (offset, max_bytes) = parse_slice_window(req)?;
        let caller_sid = self.active_agent_session_id(caller.subject);
        let rec = self
            .runs
            .get_for_caller(run_id, caller.subject, caller_sid, caller.is_admin)
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;
        let payload = encode_run_wait_snapshot(rec, offset, max_bytes, max_wait_s);
        Ok((None, payload, format!("run:{run_id}")))
    }

    fn exec_run_cancel(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let run_id = require_u64_id(req, "run_id", "missing_run_id")?;
        let caller_sid = self.active_agent_session_id(caller.subject);
        let outcome = self
            .runs
            .request_cancel(run_id, caller.subject, caller_sid, caller.is_admin, tick)
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;
        if outcome.completed_immediately
            && let Some(sid) = outcome.session_id
        {
            let _ = self.agent_sessions.confirm_run_stopped(sid, run_id, tick);
            self.agent_sessions.finish_run(sid, run_id);
        }
        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(outcome.run_id)),
            (
                String::from("state"),
                Value::Str(String::from(outcome.state.as_str())),
            ),
            (
                String::from("kill_requested"),
                Value::Bool(outcome.kill_requested),
            ),
            (
                String::from("done"),
                Value::Bool(outcome.state.is_terminal()),
            ),
        ]);
        Ok((None, payload, format!("run:{run_id}")))
    }

    fn exec_run_output(
        &self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let run_id = require_u64_id(req, "run_id", "missing_run_id")?;
        let (offset, max_bytes) = parse_slice_window(req)?;
        let caller_sid = self.active_agent_session_id(caller.subject);
        let rec = self
            .runs
            .get_for_caller(run_id, caller.subject, caller_sid, caller.is_admin)
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;
        let slice = rec.output_slice(offset, max_bytes);
        let next_offset = offset.saturating_add(slice.len()).min(rec.output.len());
        let text = String::from_utf8_lossy(slice).into_owned();
        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(rec.id)),
            (String::from("mission_id"), Value::U64(rec.mission_id)),
            (
                String::from("state"),
                Value::Str(String::from(rec.state.as_str())),
            ),
            (String::from("done"), Value::Bool(rec.state.is_terminal())),
            (String::from("offset"), Value::U64(offset as u64)),
            (String::from("next_offset"), Value::U64(next_offset as u64)),
            (String::from("output"), Value::Str(text)),
            (
                String::from("output_bytes"),
                Value::U64(rec.output.len() as u64),
            ),
            (String::from("truncated"), Value::Bool(rec.truncated)),
        ]);
        Ok((None, payload, format!("run:{run_id}")))
    }

    fn exec_run_list(
        &self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission_id = match req.arg("mission_id") {
            None | Some(Value::Null) => None,
            Some(Value::U64(n)) if *n > 0 => Some(*n),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_mission_id",
                ));
            }
        };
        let caller_sid = self.active_agent_session_id(caller.subject);
        let runs: Vec<Value> = self
            .runs
            .list_for_caller(mission_id, caller.subject, caller_sid, caller.is_admin)
            .into_iter()
            .map(encode_run_summary)
            .collect();
        let count = runs.len() as u64;
        let payload = Value::Map(vec![
            (String::from("runs"), Value::List(runs)),
            (String::from("count"), Value::U64(count)),
        ]);
        Ok((None, payload, String::from("service:run")))
    }

    fn exec_run_append_output(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let bytes: &[u8] = match req.arg("data") {
            Some(Value::Bytes(b)) => b.as_slice(),
            Some(Value::Str(s)) => s.as_bytes(),
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_data")),
        };
        let outcome = self
            .runs
            .append_output_for_pid(caller.subject.pid, bytes)
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;
        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(outcome.run_id)),
            (
                String::from("accepted"),
                Value::U64(outcome.accepted as u64),
            ),
            (
                String::from("output_bytes"),
                Value::U64(outcome.total_bytes as u64),
            ),
            (String::from("truncated"), Value::Bool(outcome.truncated)),
        ]);
        Ok((None, payload, format!("run:{}", outcome.run_id)))
    }

    /// Re-verifies that a native ELF run's target binary still exists with the exact
    /// `Stat.generation` recorded when the run was approved/enqueued.
    fn verify_elf_run_unchanged(&mut self, rec: &RunRecord) -> bool {
        if rec.kind != RunKind::Elf {
            return true;
        }
        let (Some(elf_path), Some(expected_gen)) = (
            rec.expected_elf_path.as_deref(),
            rec.expected_elf_generation,
        ) else {
            return true;
        };
        matches!(self.fs.stat(elf_path), Ok(st) if st.generation == expected_gen)
    }

    /// Marks an ELF run `Failed("elf_changed_after_approval")`, cleans up owning session tracking,
    /// and appends an explicit audit record for the post-approval TOCTOU rejection.
    fn fail_elf_toctou_run(&mut self, rec: &RunRecord, tick: u64) {
        let _ = self.runs.complete(
            rec.id,
            RunState::Failed,
            None,
            None,
            "elf_changed_after_approval",
            tick,
        );
        if let Some(sid) = rec.session_id {
            let _ = self.agent_sessions.confirm_run_stopped(sid, rec.id, tick);
            self.agent_sessions.finish_run(sid, rec.id);
        }
        let elf_path = rec.expected_elf_path.as_deref().unwrap_or(&rec.entry);
        let _ = self.record_audit(
            tick,
            rec.owner,
            None,
            "run",
            "elf_toctou_rejected",
            &format!("run/{}:{elf_path}", rec.id),
            AuditOutcome::from_error(RBusError::Conflict),
            "elf_changed_after_approval",
        );
    }

    fn exec_run_poll_spawn(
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
        let mut next_valid = None;
        while let Some(rec) = self.runs.take_pending_spawn() {
            if !self.verify_elf_run_unchanged(&rec) {
                self.fail_elf_toctou_run(&rec, tick);
                continue;
            }
            next_valid = Some(rec);
            break;
        }
        let payload = match next_valid {
            Some(rec) => {
                let args: Vec<Value> = rec.args.into_iter().map(Value::Str).collect();
                Value::Map(vec![
                    (String::from("run_id"), Value::U64(rec.id)),
                    (String::from("mission_id"), Value::U64(rec.mission_id)),
                    (String::from("branch_id"), Value::U64(rec.branch_id)),
                    (String::from("mission_scope"), Value::Str(rec.mission_scope)),
                    (
                        String::from("kind"),
                        Value::Str(String::from(rec.kind.as_str())),
                    ),
                    (String::from("entry"), Value::Str(rec.entry)),
                    (String::from("args"), Value::List(args)),
                    (String::from("timeout_s"), Value::U64(rec.timeout_s)),
                ])
            }
            None => Value::Map(vec![(String::from("run_id"), Value::U64(0))]),
        };
        Ok((None, payload, String::from("service:run")))
    }

    fn exec_run_bind_worker(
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
        let run_id = require_u64_id(req, "run_id", "invalid_run_id")?;
        let pid = require_u64_id(req, "pid", "invalid_worker_pid")?;
        let snapshot = self
            .runs
            .get(run_id)
            .cloned()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "run_not_found"))?;
        if !self.verify_elf_run_unchanged(&snapshot) {
            self.fail_elf_toctou_run(&snapshot, tick);
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "elf_changed_after_approval",
            ));
        }
        let timeout_s = snapshot.timeout_s;
        let deadline_tick = tick.saturating_add(timeout_s.saturating_mul(RUN_TICKS_PER_SEC));
        let rec = self
            .runs
            .bind_worker(run_id, pid, tick, deadline_tick)
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;
        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(rec.id)),
            (String::from("pid"), Value::U64(pid)),
            (String::from("started_tick"), Value::U64(tick)),
            (String::from("deadline_tick"), Value::U64(deadline_tick)),
            (String::from("bound"), Value::Bool(true)),
        ]);
        Ok((None, payload, format!("run:{run_id}")))
    }

    fn exec_run_poll_kills(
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
        let kills: Vec<Value> = self
            .runs
            .take_pending_kills(tick)
            .iter()
            .map(encode_pending_kill)
            .collect();
        let count = kills.len() as u64;
        let payload = Value::Map(vec![
            (String::from("kills"), Value::List(kills)),
            (String::from("count"), Value::U64(count)),
        ]);
        Ok((None, payload, String::from("service:run")))
    }

    fn exec_run_complete(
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
        let run_id = require_u64_id(req, "run_id", "invalid_run_id")?;
        let state_raw = require_str_arg(req, "state")?;
        let state = RunState::parse(state_raw)
            .filter(|s| s.is_terminal())
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_run_state"))?;
        let exit_kind = req.arg("exit_kind").and_then(Value::as_u64);
        let exit_code = req.arg("exit_code").and_then(Value::as_u64);
        let detail = optional_str_arg(req, "detail")?.unwrap_or("");

        let session_id = self
            .runs
            .complete(run_id, state, exit_kind, exit_code, detail, tick)
            .map_err(|e| ExecFailure::with_detail(map_run_error(e), e.as_str()))?;

        if let Some(sid) = session_id {
            let _ = self.agent_sessions.confirm_run_stopped(sid, run_id, tick);
            self.agent_sessions.finish_run(sid, run_id);
        }
        self.record_context_test_receipt(run_id, tick);

        let payload = Value::Map(vec![
            (String::from("run_id"), Value::U64(run_id)),
            (
                String::from("state"),
                Value::Str(String::from(state.as_str())),
            ),
            (
                String::from("session_id"),
                session_id.map_or(Value::Null, Value::U64),
            ),
            (String::from("completed"), Value::Bool(true)),
        ]);
        Ok((None, payload, format!("run:{run_id}")))
    }
}
