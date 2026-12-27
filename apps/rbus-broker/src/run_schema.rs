// SPDX-License-Identifier: Apache-2.0
//! First-party `run` `RBus` service schema registration and payload encoders.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{PendingKill, RUN_WAIT_RECOMMENDED_POLL_MS, RunRecord};
use rustic_rbus::{
    ActionDesc, ActionMask, ParamDesc, ParamType, SchemaRegistry, ServiceDesc, Value,
};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the first-party `run` isolated mission execution service (`service:run`).
pub(crate) fn register_run_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("run"),
        version: String::from("0.1.0"),
        description: String::from(
            "Isolated mission execution service (JS, WASM, and confirmation-gated native ELF) with transparent branch confinement and bounded output capture",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("start"),
                description: String::from(
                    "Start an isolated js, wasm, or confirmation-gated elf run inside an open mission branch",
                ),
                required_action: ActionMask::EXEC,
                params: vec![
                    p("mission_id", ParamType::U64, true, "Target open mission ID"),
                    p("kind", ParamType::Str, true, "Runtime kind: js, wasm, or elf"),
                    p(
                        "entry",
                        ParamType::Str,
                        true,
                        "Entry script, module, or binary path (relative to mission scope or absolute)",
                    ),
                    p(
                        "args",
                        ParamType::Str,
                        false,
                        "Optional command-line arguments (list of strings, <= 16 items)",
                    ),
                    p(
                        "timeout_s",
                        ParamType::U64,
                        false,
                        "Execution timeout in seconds (1..=120, default 30)",
                    ),
                    p(
                        "reason",
                        ParamType::Str,
                        false,
                        "Optional caller-stated reason shown in approval UI for native elf runs",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("wait"),
                description: String::from(
                    "Return a non-blocking snapshot of run status, exit code, and captured output",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    p("run_id", ParamType::U64, true, "Run identifier"),
                    p(
                        "max_wait_s",
                        ParamType::U64,
                        false,
                        "Advised client wait window in seconds (clamped <= 45)",
                    ),
                    p(
                        "offset",
                        ParamType::U64,
                        false,
                        "Byte offset into captured output (default 0)",
                    ),
                    p(
                        "max_bytes",
                        ParamType::U64,
                        false,
                        "Maximum output bytes returned in this snapshot (<= 32768)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("cancel"),
                description: String::from(
                    "Cancel a queued or running isolated run (owner or admin only)",
                ),
                required_action: ActionMask::WRITE,
                params: vec![p("run_id", ParamType::U64, true, "Run identifier")],
            },
            ActionDesc {
                name: String::from("output"),
                description: String::from(
                    "Read a bounded slice of captured stdout/stderr for a run (owner or admin only)",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    p("run_id", ParamType::U64, true, "Run identifier"),
                    p(
                        "offset",
                        ParamType::U64,
                        false,
                        "Byte offset into captured output (default 0)",
                    ),
                    p(
                        "max_bytes",
                        ParamType::U64,
                        false,
                        "Maximum output bytes to read (<= 32768)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List isolated runs visible to caller, optionally filtered by mission_id",
                ),
                required_action: ActionMask::READ,
                params: vec![p(
                    "mission_id",
                    ParamType::U64,
                    false,
                    "Optional mission ID filter",
                )],
            },
            ActionDesc {
                name: String::from("append_output"),
                description: String::from(
                    "Bound run worker only: append captured stdout/stderr bytes up to 256 KiB cap",
                ),
                required_action: ActionMask::WRITE,
                params: vec![p(
                    "data",
                    ParamType::Bytes,
                    true,
                    "Output bytes or UTF-8 string chunk",
                )],
            },
            ActionDesc {
                name: String::from("poll_spawn"),
                description: String::from(
                    "Admin: dequeue the next queued isolated run for supervisor to spawn",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("bind_worker"),
                description: String::from(
                    "Admin: bind a newly spawned worker PID to a queued isolated run before start",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("run_id", ParamType::U64, true, "Queued run identifier"),
                    p("pid", ParamType::U64, true, "Spawned worker PID"),
                ],
            },
            ActionDesc {
                name: String::from("poll_kills"),
                description: String::from(
                    "Admin: drain running workers flagged for cancel, timeout, flood, or session stop",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("complete"),
                description: String::from(
                    "Admin: record terminal state and exit status for a run and notify staged stop",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("run_id", ParamType::U64, true, "Run identifier"),
                    p(
                        "state",
                        ParamType::Str,
                        true,
                        "Terminal state: completed, failed, timed_out, cancelled, or killed",
                    ),
                    p(
                        "exit_kind",
                        ParamType::U64,
                        false,
                        "Kernel exit kind (0 = normal exit, non-zero = fault/killed)",
                    ),
                    p("exit_code", ParamType::U64, false, "Process exit code"),
                    p(
                        "detail",
                        ParamType::Str,
                        false,
                        "Optional diagnostic detail string",
                    ),
                ],
            },
        ],
    });
}

/// Encodes a compact summary map for `run.list`.
pub(crate) fn encode_run_summary(rec: &RunRecord) -> Value {
    Value::Map(vec![
        (String::from("run_id"), Value::U64(rec.id)),
        (String::from("mission_id"), Value::U64(rec.mission_id)),
        (String::from("branch_id"), Value::U64(rec.branch_id)),
        (
            String::from("mission_scope"),
            Value::Str(rec.mission_scope.clone()),
        ),
        (
            String::from("session_id"),
            rec.session_id.map_or(Value::Null, Value::U64),
        ),
        (String::from("owner_pid"), Value::U64(rec.owner.pid)),
        (
            String::from("worker_pid"),
            rec.worker_pid.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("kind"),
            Value::Str(String::from(rec.kind.as_str())),
        ),
        (String::from("entry"), Value::Str(rec.entry.clone())),
        (
            String::from("state"),
            Value::Str(String::from(rec.state.as_str())),
        ),
        (String::from("done"), Value::Bool(rec.state.is_terminal())),
        (String::from("timeout_s"), Value::U64(rec.timeout_s)),
        (
            String::from("exit_kind"),
            rec.exit_kind.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("exit_code"),
            rec.exit_code.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("output_bytes"),
            Value::U64(rec.output.len() as u64),
        ),
        (String::from("truncated"), Value::Bool(rec.truncated)),
        (String::from("error_detail"), Value::Str(rec.detail.clone())),
        (String::from("created_tick"), Value::U64(rec.created_tick)),
        (
            String::from("started_tick"),
            rec.started_tick.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("deadline_tick"),
            rec.deadline_tick.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("finished_tick"),
            rec.finished_tick.map_or(Value::Null, Value::U64),
        ),
    ])
}

/// Encodes a non-blocking `run.wait` snapshot payload.
pub(crate) fn encode_run_wait_snapshot(
    rec: &RunRecord,
    offset: usize,
    max_bytes: usize,
    max_wait_s: u64,
) -> Value {
    let slice = rec.output_slice(offset, max_bytes);
    let next_offset = offset.saturating_add(slice.len()).min(rec.output.len());
    let output_text = String::from_utf8_lossy(slice).into_owned();
    let done = rec.state.is_terminal();
    let poll_ms = if done {
        0
    } else {
        RUN_WAIT_RECOMMENDED_POLL_MS
    };
    Value::Map(vec![
        (String::from("run_id"), Value::U64(rec.id)),
        (String::from("mission_id"), Value::U64(rec.mission_id)),
        (
            String::from("kind"),
            Value::Str(String::from(rec.kind.as_str())),
        ),
        (
            String::from("state"),
            Value::Str(String::from(rec.state.as_str())),
        ),
        (String::from("done"), Value::Bool(done)),
        (
            String::from("exit_code"),
            rec.exit_code.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("exit_kind"),
            rec.exit_kind.map_or(Value::Null, Value::U64),
        ),
        (String::from("output"), Value::Str(output_text)),
        (
            String::from("output_bytes"),
            Value::U64(rec.output.len() as u64),
        ),
        (String::from("offset"), Value::U64(offset as u64)),
        (String::from("next_offset"), Value::U64(next_offset as u64)),
        (String::from("truncated"), Value::Bool(rec.truncated)),
        (String::from("error_detail"), Value::Str(rec.detail.clone())),
        (String::from("recommended_poll_ms"), Value::U64(poll_ms)),
        (String::from("max_wait_s"), Value::U64(max_wait_s)),
    ])
}

/// Encodes a [`PendingKill`] directive for `run.poll_kills`.
pub(crate) fn encode_pending_kill(kill: &PendingKill) -> Value {
    Value::Map(vec![
        (String::from("run_id"), Value::U64(kill.run_id)),
        (String::from("pid"), Value::U64(kill.worker_pid)),
        (
            String::from("reason"),
            Value::Str(String::from(kill.reason.as_str())),
        ),
        (
            String::from("target_state"),
            Value::Str(String::from(kill.target_state.as_str())),
        ),
    ])
}
