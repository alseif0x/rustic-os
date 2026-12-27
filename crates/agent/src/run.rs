// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` isolated mission run state machine, bounded output capture sink,
//! concurrency/timeout enforcement, and strict owner/session isolation.
//!
//! Coordinates `run.*` broker calls with the supervisor runner:
//! - Enforces `<= 2` concurrent active runs per mission and `<= 4` globally.
//! - Bounds execution timeouts (`30 s` default, `120 s` maximum) and output capture (`256 KiB`).
//! - Flags output flood kills after `64` writes past the `256 KiB` cap.
//! - Maps active bound worker PIDs back to `(run_id, mission_id, branch_id, mission_scope)` so
//!   the broker transparently redirects worker VFS calls into the mission's RusticFS branch.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{SubjectId, normalize_workspace_path};
use rustic_vfs::BranchId;

use crate::mission::{MissionId, path_within_scope, validate_mission_scope};
use crate::session::AgentSessionId;

/// Monotonic per-boot identifier assigned to an isolated run (`1..`).
pub type RunId = u64;

/// Default execution timeout in seconds when `timeout_s` is omitted.
pub const DEFAULT_RUN_TIMEOUT_S: u64 = 30;
/// Hard upper bound on execution timeout in seconds.
pub const MAX_RUN_TIMEOUT_S: u64 = 120;
/// Maximum simultaneously active (`Queued | Running`) runs inside a single mission.
pub const MAX_CONCURRENT_RUNS_PER_MISSION: usize = 2;
/// Maximum simultaneously active (`Queued | Running`) runs across all missions.
pub const MAX_CONCURRENT_RUNS_GLOBAL: usize = 4;
/// Hard cap on captured stdout/stderr bytes per run (`256 KiB`).
pub const MAX_RUN_OUTPUT_BYTES: usize = 262_144;
/// Maximum total (active + historical) runs retained in memory.
pub const MAX_RETAINED_RUNS: usize = 32;
/// Maximum number of command-line arguments passed to a run.
pub const MAX_RUN_ARGS: usize = 16;
/// Maximum UTF-8 byte length of any single run argument.
pub const MAX_RUN_ARG_LEN: usize = 256;
/// Number of dropped `append_output` writes after hitting [`MAX_RUN_OUTPUT_BYTES`]
/// before the broker flags the worker for termination (`output_flood`).
pub const MAX_FLOOD_WRITES_AFTER_CAP: u32 = 64;
/// Maximum UTF-8 byte length of an entry path argument.
pub const MAX_RUN_ENTRY_LEN: usize = 512;
/// Maximum UTF-8 byte length of a stored diagnostic detail string.
pub const MAX_RUN_DETAIL_LEN: usize = 256;
/// Maximum client wait window advertised by `run.wait` in seconds (fits within 45 s MCP timeout).
pub const RUN_WAIT_MAX_WAIT_S: u64 = 45;
/// Recommended client poll interval in milliseconds for non-blocking `run.wait`.
pub const RUN_WAIT_RECOMMENDED_POLL_MS: u64 = 100;
/// Kernel scheduler tick frequency (100 Hz = 10 ms per tick) used to compute `deadline_tick`.
pub const RUN_TICKS_PER_SEC: u64 = 100;
/// Default slice size returned by `run.wait` / `run.output` when `max_bytes` is omitted.
pub const DEFAULT_RUN_OUTPUT_SLICE_BYTES: usize = 16_384;
/// Upper bound on a single `run.wait` / `run.output` wire slice (`32 KiB`, within VMO budget).
pub const MAX_RUN_OUTPUT_SLICE_BYTES: usize = 32_768;

/// Runtime kind executed inside an isolated mission run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunKind {
    /// JavaScript executed via `/apps/qjs.elf` (QuickJS).
    Js,
    /// WebAssembly + WASI module executed via `/bin/wasm-run.elf`.
    Wasm,
    /// Native ELF64 executable (always requires explicit human confirmation for non-admins).
    Elf,
}

impl RunKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Js => "js",
            Self::Wasm => "wasm",
            Self::Elf => "elf",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "js" => Some(Self::Js),
            "wasm" => Some(Self::Wasm),
            "elf" => Some(Self::Elf),
            _ => None,
        }
    }
}

/// Lifecycle state of an isolated mission run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunState {
    Queued,
    Running,
    Completed,
    Failed,
    TimedOut,
    Cancelled,
    Killed,
}

impl RunState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Killed => "killed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "timed_out" => Some(Self::TimedOut),
            "cancelled" => Some(Self::Cancelled),
            "killed" => Some(Self::Killed),
            _ => None,
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::TimedOut | Self::Cancelled | Self::Killed
        )
    }
}

/// Reason a running worker has been scheduled for termination by the supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunKillReason {
    Cancelled,
    TimedOut,
    OutputFlood,
    SessionStop,
    OwnerDisconnected,
}

impl RunKillReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::OutputFlood => "output_flood",
            Self::SessionStop => "session_stopped",
            Self::OwnerDisconnected => "owner_disconnected",
        }
    }

    pub const fn target_state(self) -> RunState {
        match self {
            Self::Cancelled => RunState::Cancelled,
            Self::TimedOut => RunState::TimedOut,
            Self::OutputFlood | Self::SessionStop | Self::OwnerDisconnected => RunState::Killed,
        }
    }
}

/// Errors returned by [`RunTable`] and run argument validation helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunError {
    InvalidKind,
    InvalidScope,
    InvalidEntry,
    EntryOutsideScope,
    InvalidArgs,
    InvalidTimeout,
    TooManyMissionRuns,
    TooManyGlobalRuns,
    RunNotFound,
    NotOwner,
    InvalidState,
    WorkerAlreadyBound,
    NotBoundWorker,
    OutputFull,
    TableFull,
}

impl RunError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidKind => "invalid_run_kind",
            Self::InvalidScope => "invalid_mission_scope",
            Self::InvalidEntry => "invalid_run_entry",
            Self::EntryOutsideScope => "run_entry_outside_mission_scope",
            Self::InvalidArgs => "invalid_run_args",
            Self::InvalidTimeout => "invalid_run_timeout",
            Self::TooManyMissionRuns => "too_many_mission_runs",
            Self::TooManyGlobalRuns => "too_many_global_runs",
            Self::RunNotFound => "run_not_found",
            Self::NotOwner => "run_owner_mismatch",
            Self::InvalidState => "invalid_run_state",
            Self::WorkerAlreadyBound => "run_worker_already_bound",
            Self::NotBoundWorker => "not_bound_run_worker",
            Self::OutputFull => "run_output_full",
            Self::TableFull => "run_table_full",
        }
    }
}

/// Parameters required to enqueue a new isolated [`RunRecord`].
#[derive(Clone, Debug)]
pub struct NewRunParams {
    pub mission_id: MissionId,
    pub branch_id: BranchId,
    pub mission_scope: String,
    pub owner: SubjectId,
    pub session_id: Option<AgentSessionId>,
    pub kind: RunKind,
    pub entry: String,
    pub args: Vec<String>,
    pub timeout_s: Option<u64>,
    pub created_tick: u64,
    pub expected_elf_path: Option<String>,
    pub expected_elf_generation: Option<u64>,
}

/// Outcome of an `append_output_for_pid` write that succeeded (within cap).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendOutputOutcome {
    pub run_id: RunId,
    pub accepted: usize,
    pub total_bytes: usize,
    pub truncated: bool,
}

/// Outcome of `request_cancel`, indicating whether the run ended immediately (`Queued`)
/// or was flagged for asynchronous termination by the supervisor (`Running`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelRunOutcome {
    pub run_id: RunId,
    pub state: RunState,
    pub completed_immediately: bool,
    pub kill_requested: bool,
    pub session_id: Option<AgentSessionId>,
}

/// Kill directive drained by the supervisor via `run.poll_kills`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingKill {
    pub run_id: RunId,
    pub worker_pid: u64,
    pub reason: RunKillReason,
    pub target_state: RunState,
}

/// Complete broker-owned state for one isolated mission run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    pub id: RunId,
    pub mission_id: MissionId,
    pub branch_id: BranchId,
    pub mission_scope: String,
    pub owner: SubjectId,
    pub session_id: Option<AgentSessionId>,
    pub kind: RunKind,
    pub entry: String,
    pub args: Vec<String>,
    pub timeout_s: u64,
    pub state: RunState,
    pub worker_pid: Option<u64>,
    pub created_tick: u64,
    pub started_tick: Option<u64>,
    pub deadline_tick: Option<u64>,
    pub finished_tick: Option<u64>,
    pub exit_kind: Option<u64>,
    pub exit_code: Option<u64>,
    pub detail: String,
    pub output: Vec<u8>,
    pub truncated: bool,
    pub dropped_writes: u32,
    pub kill_requested: bool,
    pub kill_reason: Option<RunKillReason>,
    pub kill_dispatched: bool,
    pub expected_elf_path: Option<String>,
    pub expected_elf_generation: Option<u64>,
}

impl RunRecord {
    /// Returns `true` when `caller` (and active `caller_session_id`) owns this run.
    pub fn is_owned_by(
        &self,
        caller: SubjectId,
        caller_session_id: Option<AgentSessionId>,
        is_admin: bool,
    ) -> bool {
        is_admin || (self.owner == caller && self.session_id == caller_session_id)
    }

    /// Returns a bounded slice of captured output starting at `offset` (at most `max_bytes`).
    pub fn output_slice(&self, offset: usize, max_bytes: usize) -> &[u8] {
        let clamped_max = max_bytes.min(MAX_RUN_OUTPUT_SLICE_BYTES);
        if offset >= self.output.len() || clamped_max == 0 {
            return &[];
        }
        let end = offset.saturating_add(clamped_max).min(self.output.len());
        &self.output[offset..end]
    }
}

/// Validates and canonicalizes an isolated run entry path against `mission_scope`.
///
/// - Rejects empty paths, overlong paths, control characters, NUL, and `..` traversal.
/// - For [`RunKind::Js`] and [`RunKind::Wasm`]: joins relative paths with `mission_scope` and
///   enforces strict confinement inside `mission_scope` (never `/`, `/vault`, or `/missions`).
/// - For [`RunKind::Elf`]: joins relative paths with `mission_scope`; accepts normalized absolute
///   paths outside `/vault`, `/missions`, and `/` (subject to mandatory human confirmation in the
///   broker).
pub fn resolve_run_entry(
    kind: RunKind,
    mission_scope: &str,
    raw_entry: &str,
) -> Result<String, RunError> {
    let norm_scope = validate_mission_scope(mission_scope).map_err(|_| RunError::InvalidScope)?;
    let trimmed = raw_entry.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RUN_ENTRY_LEN
        || trimmed
            .chars()
            .any(|ch| (ch as u32) <= 0x1F || ch == '\x7F')
    {
        return Err(RunError::InvalidEntry);
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(RunError::InvalidEntry);
    }

    let candidate = if trimmed.starts_with('/') {
        String::from(trimmed)
    } else if norm_scope == "/" {
        format!("/{trimmed}")
    } else {
        format!("{norm_scope}/{trimmed}")
    };

    let norm = normalize_workspace_path(&candidate).map_err(|_| RunError::InvalidEntry)?;
    if norm == "/"
        || norm == "/vault"
        || norm.starts_with("/vault/")
        || norm == "/missions"
        || norm.starts_with("/missions/")
    {
        return Err(RunError::EntryOutsideScope);
    }

    match kind {
        RunKind::Js | RunKind::Wasm => {
            if !path_within_scope(&norm, &norm_scope) {
                return Err(RunError::EntryOutsideScope);
            }
            Ok(norm)
        }
        RunKind::Elf => {
            if !trimmed.starts_with('/') && !path_within_scope(&norm, &norm_scope) {
                return Err(RunError::EntryOutsideScope);
            }
            Ok(norm)
        }
    }
}

/// Validates run command-line arguments (`<= 16` args, each `<= 256` bytes, no control chars).
pub fn validate_run_args(args: &[String]) -> Result<Vec<String>, RunError> {
    if args.len() > MAX_RUN_ARGS {
        return Err(RunError::InvalidArgs);
    }
    let mut clean = Vec::with_capacity(args.len());
    for arg in args {
        if arg.len() > MAX_RUN_ARG_LEN || arg.chars().any(|ch| (ch as u32) <= 0x1F || ch == '\x7F')
        {
            return Err(RunError::InvalidArgs);
        }
        clean.push(arg.clone());
    }
    Ok(clean)
}

/// Validates and resolves `timeout_s` (`1..=120`, defaulting to `30`).
pub const fn validate_run_timeout_s(timeout_s: Option<u64>) -> Result<u64, RunError> {
    match timeout_s {
        None => Ok(DEFAULT_RUN_TIMEOUT_S),
        Some(0) => Err(RunError::InvalidTimeout),
        Some(s) if s > MAX_RUN_TIMEOUT_S => Err(RunError::InvalidTimeout),
        Some(s) => Ok(s),
    }
}

/// Sanitizes a diagnostic detail string (strips control characters and caps length).
pub fn sanitize_run_detail(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_RUN_DETAIL_LEN)
        .collect()
}

/// Broker-owned bounded table managing isolated mission runs, spawn/kill queues,
/// PID-to-mission routing, and per-run 256 KiB output capture buffers.
#[derive(Clone, Debug)]
pub struct RunTable {
    runs: Vec<RunRecord>,
    pending_spawns: VecDeque<RunId>,
    next_id: RunId,
}

impl Default for RunTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RunTable {
    pub const fn new() -> Self {
        Self {
            runs: Vec::new(),
            pending_spawns: VecDeque::new(),
            next_id: 1,
        }
    }

    /// Returns total currently active (`Queued | Running`) runs across all missions.
    pub fn active_count_global(&self) -> usize {
        self.runs.iter().filter(|r| r.state.is_active()).count()
    }

    /// Returns currently active (`Queued | Running`) runs inside `mission_id`.
    pub fn active_count_for_mission(&self, mission_id: MissionId) -> usize {
        self.runs
            .iter()
            .filter(|r| r.mission_id == mission_id && r.state.is_active())
            .count()
    }

    /// Validates all limits, sanitizes paths/args, and enqueues a new `Queued` run.
    pub fn enqueue(&mut self, params: NewRunParams) -> Result<&RunRecord, RunError> {
        if params.mission_id == 0 || params.branch_id == 0 || params.owner.pid == 0 {
            return Err(RunError::InvalidEntry);
        }
        let norm_scope =
            validate_mission_scope(&params.mission_scope).map_err(|_| RunError::InvalidScope)?;
        let entry = resolve_run_entry(params.kind, &norm_scope, &params.entry)?;
        let args = validate_run_args(&params.args)?;
        let timeout_s = validate_run_timeout_s(params.timeout_s)?;

        if self.active_count_global() >= MAX_CONCURRENT_RUNS_GLOBAL {
            return Err(RunError::TooManyGlobalRuns);
        }
        if self.active_count_for_mission(params.mission_id) >= MAX_CONCURRENT_RUNS_PER_MISSION {
            return Err(RunError::TooManyMissionRuns);
        }

        if self.runs.len() >= MAX_RETAINED_RUNS {
            if let Some(pos) = self.runs.iter().position(|r| r.state.is_terminal()) {
                self.runs.remove(pos);
            } else {
                return Err(RunError::TableFull);
            }
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1).max(1);
        self.runs.push(RunRecord {
            id,
            mission_id: params.mission_id,
            branch_id: params.branch_id,
            mission_scope: norm_scope,
            owner: params.owner,
            session_id: params.session_id.filter(|&sid| sid > 0),
            kind: params.kind,
            entry,
            args,
            timeout_s,
            state: RunState::Queued,
            worker_pid: None,
            created_tick: params.created_tick,
            started_tick: None,
            deadline_tick: None,
            finished_tick: None,
            exit_kind: None,
            exit_code: None,
            detail: String::new(),
            output: Vec::new(),
            truncated: false,
            dropped_writes: 0,
            kill_requested: false,
            kill_reason: None,
            kill_dispatched: false,
            expected_elf_path: params.expected_elf_path,
            expected_elf_generation: params.expected_elf_generation,
        });
        self.pending_spawns.push_back(id);
        Ok(self.runs.last().expect("just pushed"))
    }

    /// Dequeues the next `Queued` (and not-cancelled) run for supervisor to spawn.
    pub fn take_pending_spawn(&mut self) -> Option<RunRecord> {
        while let Some(run_id) = self.pending_spawns.pop_front() {
            if let Some(rec) = self.runs.iter().find(|r| r.id == run_id)
                && rec.state == RunState::Queued
                && !rec.kill_requested
                && rec.worker_pid.is_none()
            {
                return Some(rec.clone());
            }
        }
        None
    }

    /// Binds a newly spawned worker `pid` to `Queued` run `run_id`, transitioning it to `Running`.
    pub fn bind_worker(
        &mut self,
        run_id: RunId,
        pid: u64,
        started_tick: u64,
        deadline_tick: u64,
    ) -> Result<&RunRecord, RunError> {
        if pid == 0 {
            return Err(RunError::InvalidState);
        }
        if self
            .runs
            .iter()
            .any(|r| r.state == RunState::Running && r.worker_pid == Some(pid))
        {
            return Err(RunError::WorkerAlreadyBound);
        }
        let pos = self
            .runs
            .iter()
            .position(|r| r.id == run_id)
            .ok_or(RunError::RunNotFound)?;
        let rec = &mut self.runs[pos];
        if rec.worker_pid.is_some() {
            return Err(RunError::WorkerAlreadyBound);
        }
        if rec.state != RunState::Queued || rec.kill_requested {
            return Err(RunError::InvalidState);
        }
        rec.worker_pid = Some(pid);
        rec.state = RunState::Running;
        rec.started_tick = Some(started_tick);
        rec.deadline_tick = Some(deadline_tick);
        Ok(&self.runs[pos])
    }

    /// Returns `(run_id, mission_id, branch_id, mission_scope)` if `pid` is currently bound to
    /// an active `Running` run, enabling transparent VFS branch routing in the broker.
    pub fn active_run_for_pid(&self, pid: u64) -> Option<(RunId, MissionId, BranchId, String)> {
        if pid == 0 {
            return None;
        }
        self.runs.iter().find_map(|r| {
            if r.state == RunState::Running && r.worker_pid == Some(pid) {
                Some((r.id, r.mission_id, r.branch_id, r.mission_scope.clone()))
            } else {
                None
            }
        })
    }

    /// Appends captured stdout/stderr bytes from the kernel-authenticated worker `pid`.
    ///
    /// Caps stored output at [`MAX_RUN_OUTPUT_BYTES`] (256 KiB). Once full, sets `truncated = true`,
    /// increments `dropped_writes`, sets `kill_requested = true` once `dropped_writes` reaches
    /// [`MAX_FLOOD_WRITES_AFTER_CAP`], and returns `Err(RunError::OutputFull)`.
    pub fn append_output_for_pid(
        &mut self,
        pid: u64,
        bytes: &[u8],
    ) -> Result<AppendOutputOutcome, RunError> {
        if pid == 0 {
            return Err(RunError::NotBoundWorker);
        }
        let rec = self
            .runs
            .iter_mut()
            .find(|r| r.state == RunState::Running && r.worker_pid == Some(pid))
            .ok_or(RunError::NotBoundWorker)?;

        if bytes.is_empty() {
            return Ok(AppendOutputOutcome {
                run_id: rec.id,
                accepted: 0,
                total_bytes: rec.output.len(),
                truncated: rec.truncated,
            });
        }

        let current_len = rec.output.len();
        if current_len >= MAX_RUN_OUTPUT_BYTES {
            rec.truncated = true;
            rec.dropped_writes = rec.dropped_writes.saturating_add(1);
            if rec.dropped_writes >= MAX_FLOOD_WRITES_AFTER_CAP {
                rec.kill_requested = true;
                if rec.kill_reason.is_none() {
                    rec.kill_reason = Some(RunKillReason::OutputFlood);
                }
            }
            return Err(RunError::OutputFull);
        }

        let remaining = MAX_RUN_OUTPUT_BYTES - current_len;
        if bytes.len() <= remaining {
            rec.output.extend_from_slice(bytes);
            Ok(AppendOutputOutcome {
                run_id: rec.id,
                accepted: bytes.len(),
                total_bytes: rec.output.len(),
                truncated: rec.truncated,
            })
        } else {
            rec.output.extend_from_slice(&bytes[..remaining]);
            rec.truncated = true;
            rec.dropped_writes = rec.dropped_writes.saturating_add(1);
            if rec.dropped_writes >= MAX_FLOOD_WRITES_AFTER_CAP {
                rec.kill_requested = true;
                if rec.kill_reason.is_none() {
                    rec.kill_reason = Some(RunKillReason::OutputFlood);
                }
            }
            Err(RunError::OutputFull)
        }
    }

    /// Requests cancellation of `run_id` after enforcing strict owner/session isolation.
    ///
    /// - If `Queued`: transitions immediately to `Cancelled`.
    /// - If `Running`: sets `kill_requested = true` so the supervisor kills and reaps the worker.
    pub fn request_cancel(
        &mut self,
        run_id: RunId,
        caller: SubjectId,
        caller_session_id: Option<AgentSessionId>,
        is_admin: bool,
        tick: u64,
    ) -> Result<CancelRunOutcome, RunError> {
        let rec = self
            .runs
            .iter_mut()
            .find(|r| r.id == run_id)
            .ok_or(RunError::RunNotFound)?;
        if !rec.is_owned_by(caller, caller_session_id, is_admin) {
            return Err(RunError::NotOwner);
        }
        match rec.state {
            RunState::Queued => {
                rec.state = RunState::Cancelled;
                rec.finished_tick = Some(tick);
                rec.detail = String::from("cancelled");
                rec.kill_requested = true;
                rec.kill_reason = Some(RunKillReason::Cancelled);
                Ok(CancelRunOutcome {
                    run_id: rec.id,
                    state: rec.state,
                    completed_immediately: true,
                    kill_requested: true,
                    session_id: rec.session_id,
                })
            }
            RunState::Running => {
                rec.kill_requested = true;
                if rec.kill_reason.is_none() {
                    rec.kill_reason = Some(RunKillReason::Cancelled);
                }
                Ok(CancelRunOutcome {
                    run_id: rec.id,
                    state: rec.state,
                    completed_immediately: false,
                    kill_requested: true,
                    session_id: rec.session_id,
                })
            }
            _ => Err(RunError::InvalidState),
        }
    }

    /// Cancels `Queued` runs and marks all `Running` runs of `session_id` for termination.
    ///
    /// Returns the IDs of runs that were still `Queued` and therefore terminated immediately
    /// (so staged stop can confirm them right away without waiting for supervisor).
    pub fn request_kill_for_session(
        &mut self,
        session_id: AgentSessionId,
        tick: u64,
    ) -> Vec<RunId> {
        let mut cancelled_queued = Vec::new();
        for rec in &mut self.runs {
            if rec.session_id != Some(session_id) {
                continue;
            }
            match rec.state {
                RunState::Queued => {
                    rec.state = RunState::Cancelled;
                    rec.finished_tick = Some(tick);
                    rec.detail = String::from("session_stopped");
                    rec.kill_requested = true;
                    rec.kill_reason = Some(RunKillReason::SessionStop);
                    cancelled_queued.push(rec.id);
                }
                RunState::Running => {
                    rec.kill_requested = true;
                    if rec.kill_reason.is_none() {
                        rec.kill_reason = Some(RunKillReason::SessionStop);
                    }
                }
                _ => {}
            }
        }
        cancelled_queued
    }

    /// Cancels `Queued` runs and marks `Running` runs owned by `owner` (with no session or any
    /// session) for termination when the owner's IPC connection drops.
    pub fn request_kill_for_owner(&mut self, owner: SubjectId, tick: u64) -> Vec<RunId> {
        let mut cancelled_queued = Vec::new();
        for rec in &mut self.runs {
            if rec.owner != owner {
                continue;
            }
            match rec.state {
                RunState::Queued => {
                    rec.state = RunState::Cancelled;
                    rec.finished_tick = Some(tick);
                    rec.detail = String::from("owner_disconnected");
                    rec.kill_requested = true;
                    rec.kill_reason = Some(RunKillReason::OwnerDisconnected);
                    cancelled_queued.push(rec.id);
                }
                RunState::Running => {
                    rec.kill_requested = true;
                    if rec.kill_reason.is_none() {
                        rec.kill_reason = Some(RunKillReason::OwnerDisconnected);
                    }
                }
                _ => {}
            }
        }
        cancelled_queued
    }

    /// Returns the IDs of all active (`Queued | Running`) runs belonging to `session_id`.
    pub fn active_run_ids_for_session(&self, session_id: AgentSessionId) -> Vec<RunId> {
        self.runs
            .iter()
            .filter(|r| r.session_id == Some(session_id) && r.state.is_active())
            .map(|r| r.id)
            .collect()
    }

    /// Drains all `Running` runs that must be terminated by supervisor at `now_tick`
    /// (cancelled, session-stopped, output-flooded, or timed out where `now_tick >= deadline_tick`).
    pub fn take_pending_kills(&mut self, now_tick: u64) -> Vec<PendingKill> {
        let mut kills = Vec::new();
        for rec in &mut self.runs {
            if rec.state != RunState::Running {
                continue;
            }
            if !rec.kill_requested
                && rec
                    .deadline_tick
                    .is_some_and(|deadline| now_tick >= deadline)
            {
                rec.kill_requested = true;
                rec.kill_reason = Some(RunKillReason::TimedOut);
            }
            if rec.kill_requested
                && !rec.kill_dispatched
                && let Some(pid) = rec.worker_pid
            {
                let reason = rec.kill_reason.unwrap_or(RunKillReason::Cancelled);
                rec.kill_dispatched = true;
                kills.push(PendingKill {
                    run_id: rec.id,
                    worker_pid: pid,
                    reason,
                    target_state: reason.target_state(),
                });
            }
        }
        kills
    }

    /// Marks `run_id` terminal and returns its owning `Option<AgentSessionId>` so the broker
    /// can remove it from active runs and confirm `StagedStop::confirm_run_stopped`.
    pub fn complete(
        &mut self,
        run_id: RunId,
        state: RunState,
        exit_kind: Option<u64>,
        exit_code: Option<u64>,
        detail: &str,
        tick: u64,
    ) -> Result<Option<AgentSessionId>, RunError> {
        if !state.is_terminal() {
            return Err(RunError::InvalidState);
        }
        let rec = self
            .runs
            .iter_mut()
            .find(|r| r.id == run_id)
            .ok_or(RunError::RunNotFound)?;
        if rec.state.is_terminal() {
            return Err(RunError::InvalidState);
        }
        rec.state = state;
        rec.exit_kind = exit_kind;
        rec.exit_code = exit_code;
        rec.detail = sanitize_run_detail(detail);
        rec.finished_tick = Some(tick);
        Ok(rec.session_id)
    }

    /// Looks up `run_id` by ID without ownership filtering (for broker internal / admin helpers).
    pub fn get(&self, run_id: RunId) -> Option<&RunRecord> {
        self.runs.iter().find(|r| r.id == run_id)
    }

    /// Looks up `run_id` enforcing strict owner/session isolation (`is_admin` bypasses).
    pub fn get_for_caller(
        &self,
        run_id: RunId,
        caller: SubjectId,
        caller_session_id: Option<AgentSessionId>,
        is_admin: bool,
    ) -> Result<&RunRecord, RunError> {
        let rec = self.get(run_id).ok_or(RunError::RunNotFound)?;
        if !rec.is_owned_by(caller, caller_session_id, is_admin) {
            return Err(RunError::NotOwner);
        }
        Ok(rec)
    }

    /// Lists runs visible to `caller` (optionally filtered by `mission_id`).
    pub fn list_for_caller(
        &self,
        mission_id: Option<MissionId>,
        caller: SubjectId,
        caller_session_id: Option<AgentSessionId>,
        is_admin: bool,
    ) -> Vec<&RunRecord> {
        self.runs
            .iter()
            .filter(|r| {
                r.is_owned_by(caller, caller_session_id, is_admin)
                    && mission_id.is_none_or(|mid| r.mission_id == mid)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn subj(pid: u64) -> SubjectId {
        SubjectId::new(1, pid)
    }

    fn base_params(mission_id: u64, kind: RunKind, entry: &str) -> NewRunParams {
        NewRunParams {
            mission_id,
            branch_id: mission_id * 10,
            mission_scope: String::from("/work/app"),
            owner: subj(20),
            session_id: Some(1),
            kind,
            entry: String::from(entry),
            args: Vec::new(),
            timeout_s: None,
            created_tick: 100,
            expected_elf_path: None,
            expected_elf_generation: None,
        }
    }

    #[test]
    fn entry_resolution_confines_js_wasm_and_rejects_traversal() {
        assert_eq!(
            resolve_run_entry(RunKind::Js, "/work/app", "tests/run.js"),
            Ok(String::from("/work/app/tests/run.js"))
        );
        assert_eq!(
            resolve_run_entry(RunKind::Wasm, "/work/app", "/work/app/bin/check.wasm"),
            Ok(String::from("/work/app/bin/check.wasm"))
        );
        assert_eq!(
            resolve_run_entry(RunKind::Js, "/work/app", "../other/x.js"),
            Err(RunError::InvalidEntry)
        );
        assert_eq!(
            resolve_run_entry(RunKind::Js, "/work/app", "/work/other/x.js"),
            Err(RunError::EntryOutsideScope)
        );
        assert_eq!(
            resolve_run_entry(RunKind::Wasm, "/work/app", "/vault/secret.wasm"),
            Err(RunError::EntryOutsideScope)
        );
        assert_eq!(
            resolve_run_entry(RunKind::Js, "/work/app", "/missions/1/x.js"),
            Err(RunError::EntryOutsideScope)
        );
        // Native ELF accepts installed absolute binaries outside /vault and /missions,
        // and joins relative paths inside the mission scope.
        assert_eq!(
            resolve_run_entry(RunKind::Elf, "/work/app", "/apps/lua.elf"),
            Ok(String::from("/apps/lua.elf"))
        );
        assert_eq!(
            resolve_run_entry(RunKind::Elf, "/work/app", "build/test.elf"),
            Ok(String::from("/work/app/build/test.elf"))
        );
        assert_eq!(
            resolve_run_entry(RunKind::Elf, "/work/app", "/vault/evil.elf"),
            Err(RunError::EntryOutsideScope)
        );
    }

    #[test]
    fn concurrency_limits_and_timeout_and_arg_validation() {
        let mut table = RunTable::new();
        // Timeout bounds: 0 and > 120 rejected; default is 30.
        let mut bad_t0 = base_params(1, RunKind::Js, "a.js");
        bad_t0.timeout_s = Some(0);
        assert_eq!(table.enqueue(bad_t0), Err(RunError::InvalidTimeout));

        let mut bad_t121 = base_params(1, RunKind::Js, "a.js");
        bad_t121.timeout_s = Some(MAX_RUN_TIMEOUT_S + 1);
        assert_eq!(table.enqueue(bad_t121), Err(RunError::InvalidTimeout));

        // Arg count and length bounds.
        let mut too_many_args = base_params(1, RunKind::Js, "a.js");
        too_many_args.args = vec![String::from("x"); MAX_RUN_ARGS + 1];
        assert_eq!(table.enqueue(too_many_args), Err(RunError::InvalidArgs));

        let mut huge_arg = base_params(1, RunKind::Js, "a.js");
        huge_arg.args = vec!["a".repeat(MAX_RUN_ARG_LEN + 1)];
        assert_eq!(table.enqueue(huge_arg), Err(RunError::InvalidArgs));

        // 2 per mission, 4 global.
        let r1 = table.enqueue(base_params(1, RunKind::Js, "a.js")).unwrap();
        assert_eq!(r1.id, 1);
        assert_eq!(r1.timeout_s, DEFAULT_RUN_TIMEOUT_S);
        let r2 = table.enqueue(base_params(1, RunKind::Js, "b.js")).unwrap();
        assert_eq!(r2.id, 2);
        assert_eq!(
            table.enqueue(base_params(1, RunKind::Js, "c.js")),
            Err(RunError::TooManyMissionRuns)
        );

        let _ = table
            .enqueue(base_params(2, RunKind::Wasm, "a.wasm"))
            .unwrap();
        let _ = table
            .enqueue(base_params(2, RunKind::Wasm, "b.wasm"))
            .unwrap();
        assert_eq!(
            table.enqueue(base_params(3, RunKind::Js, "a.js")),
            Err(RunError::TooManyGlobalRuns)
        );
    }

    #[test]
    fn output_cap_and_flood_kill_and_timeout_kills_and_ownership() {
        let mut table = RunTable::new();
        let r1_id = table
            .enqueue(base_params(1, RunKind::Js, "t.js"))
            .unwrap()
            .id;
        let spawned = table.take_pending_spawn().unwrap();
        assert_eq!(spawned.id, r1_id);
        assert!(table.take_pending_spawn().is_none());

        table
            .bind_worker(r1_id, 77, 100, 100 + 30 * RUN_TICKS_PER_SEC)
            .unwrap();
        assert_eq!(
            table.active_run_for_pid(77),
            Some((r1_id, 1, 10, String::from("/work/app")))
        );

        // Non-bound PID cannot append output.
        assert_eq!(
            table.append_output_for_pid(78, b"spoof"),
            Err(RunError::NotBoundWorker)
        );

        // Fill up to exactly 256 KiB cleanly.
        let chunk = vec![b'A'; 65_536];
        for _ in 0..4 {
            let out = table.append_output_for_pid(77, &chunk).unwrap();
            assert!(!out.truncated);
        }
        assert_eq!(table.get(r1_id).unwrap().output.len(), MAX_RUN_OUTPUT_BYTES);

        // Next writes fail with OutputFull and trigger flood kill at MAX_FLOOD_WRITES_AFTER_CAP.
        for i in 1..=MAX_FLOOD_WRITES_AFTER_CAP {
            assert_eq!(
                table.append_output_for_pid(77, b"overflow"),
                Err(RunError::OutputFull)
            );
            let rec = table.get(r1_id).unwrap();
            assert!(rec.truncated);
            assert_eq!(rec.dropped_writes, i);
            assert_eq!(rec.kill_requested, i >= MAX_FLOOD_WRITES_AFTER_CAP);
        }

        let kills = table.take_pending_kills(200);
        assert_eq!(kills.len(), 1);
        assert_eq!(kills[0].run_id, r1_id);
        assert_eq!(kills[0].worker_pid, 77);
        assert_eq!(kills[0].reason, RunKillReason::OutputFlood);
        assert_eq!(kills[0].target_state, RunState::Killed);

        // Cross-session and cross-PID isolation.
        assert_eq!(
            table.get_for_caller(r1_id, subj(20), Some(2), false),
            Err(RunError::NotOwner)
        );
        assert_eq!(
            table.get_for_caller(r1_id, subj(21), Some(1), false),
            Err(RunError::NotOwner)
        );
        assert!(
            table
                .get_for_caller(r1_id, subj(20), Some(1), false)
                .is_ok()
        );
        assert!(table.get_for_caller(r1_id, subj(99), None, true).is_ok());

        // Complete returns session_id and removes PID from active_run_for_pid.
        let sid = table
            .complete(
                r1_id,
                RunState::Killed,
                Some(1),
                Some(0),
                "output_flood",
                210,
            )
            .unwrap();
        assert_eq!(sid, Some(1));
        assert!(table.active_run_for_pid(77).is_none());

        // Timeout test: run #2 expires at deadline_tick.
        let mut p2 = base_params(1, RunKind::Js, "loop.js");
        p2.timeout_s = Some(2);
        let r2_id = table.enqueue(p2).unwrap().id;
        let _ = table.take_pending_spawn().unwrap();
        table.bind_worker(r2_id, 88, 500, 700).unwrap();
        assert!(table.take_pending_kills(699).is_empty());
        let timed_out = table.take_pending_kills(700);
        assert_eq!(timed_out.len(), 1);
        assert_eq!(timed_out[0].run_id, r2_id);
        assert_eq!(timed_out[0].reason, RunKillReason::TimedOut);
        assert_eq!(timed_out[0].target_state, RunState::TimedOut);
    }

    #[test]
    fn queued_cancel_and_session_kill_and_retention_eviction() {
        let mut table = RunTable::new();
        let q1 = table
            .enqueue(base_params(1, RunKind::Js, "q1.js"))
            .unwrap()
            .id;
        let outcome = table
            .request_cancel(q1, subj(20), Some(1), false, 150)
            .unwrap();
        assert!(outcome.completed_immediately);
        assert_eq!(outcome.state, RunState::Cancelled);
        assert!(table.take_pending_spawn().is_none());

        // Session kill immediately cancels queued runs and flags running runs.
        let q2 = table
            .enqueue(base_params(1, RunKind::Js, "q2.js"))
            .unwrap()
            .id;
        let _ = table.take_pending_spawn().unwrap();
        table.bind_worker(q2, 91, 200, 3200).unwrap();
        let q3 = table
            .enqueue(base_params(1, RunKind::Js, "q3.js"))
            .unwrap()
            .id;
        assert_eq!(table.active_run_ids_for_session(1), vec![q2, q3]);

        let immediate = table.request_kill_for_session(1, 250);
        assert_eq!(immediate, vec![q3]);
        assert_eq!(table.get(q3).unwrap().state, RunState::Cancelled);
        let kills = table.take_pending_kills(250);
        assert_eq!(kills.len(), 1);
        assert_eq!(kills[0].run_id, q2);
        assert_eq!(kills[0].reason, RunKillReason::SessionStop);
        table
            .complete(
                q2,
                RunState::Killed,
                Some(1),
                Some(0),
                "session_stopped",
                260,
            )
            .unwrap();

        // Retention eviction keeps table bounded at MAX_RETAINED_RUNS.
        for i in 0..(MAX_RETAINED_RUNS + 5) {
            let id = table
                .enqueue(base_params(1, RunKind::Js, "ok.js"))
                .unwrap()
                .id;
            let _ = table.take_pending_spawn();
            table.bind_worker(id, 1000 + i as u64, 300, 3300).unwrap();
            table
                .complete(id, RunState::Completed, Some(0), Some(0), "", 305)
                .unwrap();
        }
        assert_eq!(table.runs.len(), MAX_RETAINED_RUNS);
    }
}
