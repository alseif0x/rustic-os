// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Ring-3 pseudo-terminal (PTY) master/slave stream manager and `RBus`
//! `pty.*` service handlers (`pty.{open,spawn,bind_slave,write,read,resize,close,info}`).
//!
//! All master<->slave byte streams travel over `RBus`'s shared-VMO IPC transport with
//! bounded ring buffers, live `(cols, rows, resize_seq)` window-size propagation,
//! and strict allowlisted Ring-3 child spawning through `supervisor`.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess};
use crate::launch_args::launch_path;

/// Maximum concurrent live PTY sessions retained by the broker.
pub const MAX_PTYS: usize = 8;
/// Maximum buffered bytes from master (terminal keyboard) to slave (TUI child).
pub const MAX_MASTER_TO_SLAVE_BYTES: usize = 16_384;
/// Maximum buffered bytes from slave (TUI ANSI output) to master (terminal renderer).
pub const MAX_SLAVE_TO_MASTER_BYTES: usize = 65_536;
/// Maximum bytes accepted/returned in a single `pty.write` or `pty.read` RPC.
pub const MAX_PTY_CHUNK_BYTES: usize = 12_288;

/// File `/bin/edit.elf` opens when `pty.spawn` names none.
const DEFAULT_PTY_EDIT_PATH: &str = "/work/untitled.txt";

/// Queued Ring-3 PTY slave spawn request drained by `supervisor` via `sys.poll_control`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPtySpawn {
    pub pty_id: u64,
    pub owner_pid: u64,
    pub elf_path: String,
    /// File the child edits; the only workspace path it is given rights on.
    pub args: String,
    pub cols: u16,
    pub rows: u16,
}

struct PtySession {
    id: u64,
    owner_pid: u64,
    /// Process the supervisor spawned on the slave side; `None` until bound.
    slave_pid: Option<u64>,
    cols: u16,
    rows: u16,
    resize_seq: u64,
    program: String,
    master_to_slave: VecDeque<u8>,
    slave_to_master: VecDeque<u8>,
    closed: bool,
    exit_code: u64,
    bytes_in: u64,
    bytes_out: u64,
}

impl PtySession {
    /// The master side belongs to the opener, the slave side to the bound child.
    fn check_role(&self, caller: CallerContext, is_master: bool) -> Result<(), ExecFailure> {
        let holder = if is_master {
            Some(self.owner_pid)
        } else {
            self.slave_pid
        };
        if caller.is_admin || holder == Some(caller.subject.pid) {
            return Ok(());
        }
        Err(ExecFailure::with_detail(
            RBusError::Denied,
            if is_master {
                "pty_not_owner"
            } else {
                "pty_not_slave"
            },
        ))
    }

    /// Either end, for calls that concern the whole session.
    fn check_either_role(&self, caller: CallerContext) -> Result<(), ExecFailure> {
        self.check_role(caller, true)
            .or_else(|_| self.check_role(caller, false))
    }
}

/// Manages Ring-3 PTY master/slave sessions inside [`BrokerEngine`].
pub struct PtyManager {
    next_id: u64,
    sessions: Vec<PtySession>,
    pending_spawn: Option<PendingPtySpawn>,
}

impl Default for PtyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PtyManager {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            sessions: Vec::new(),
            pending_spawn: None,
        }
    }

    pub fn open(
        &mut self,
        owner_pid: u64,
        cols: u16,
        rows: u16,
    ) -> Result<(u64, u16, u16), RBusError> {
        // Reclaim closed sessions if at capacity before rejecting.
        if self.sessions.len() >= MAX_PTYS
            && let Some(pos) = self.sessions.iter().position(|s| s.closed)
        {
            self.sessions.remove(pos);
        }
        if self.sessions.len() >= MAX_PTYS {
            return Err(RBusError::Full);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let cols = cols.clamp(16, 240);
        let rows = rows.clamp(4, 120);
        self.sessions.push(PtySession {
            id,
            owner_pid,
            slave_pid: None,
            cols,
            rows,
            resize_seq: 1,
            program: String::new(),
            master_to_slave: VecDeque::new(),
            slave_to_master: VecDeque::new(),
            closed: false,
            exit_code: 0,
            bytes_in: 0,
            bytes_out: 0,
        });
        Ok((id, cols, rows))
    }

    /// Ends the sessions a departed client took part in. The owner's go away entirely; when
    /// only the slave is gone the owner can still drain its last output.
    pub fn client_gone(&mut self, pid: u64) {
        self.sessions.retain(|s| s.owner_pid != pid);
        if self.pending_spawn.as_ref().is_some_and(|sp| {
            sp.owner_pid == pid || !self.sessions.iter().any(|s| s.id == sp.pty_id)
        }) {
            self.pending_spawn = None;
        }
        for sess in &mut self.sessions {
            if sess.slave_pid == Some(pid) {
                sess.slave_pid = None;
                sess.closed = true;
            }
        }
    }

    pub fn take_pending_spawn(&mut self) -> Option<PendingPtySpawn> {
        self.pending_spawn.take()
    }

    pub fn has_pending_spawn(&self) -> bool {
        self.pending_spawn.is_some()
    }

    fn find(&self, id: u64) -> Option<&PtySession> {
        self.sessions.iter().find(|s| s.id == id)
    }

    fn find_mut(&mut self, id: u64) -> Option<&mut PtySession> {
        self.sessions.iter_mut().find(|s| s.id == id)
    }
}

fn pty_param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the first-party `pty` service schema on `registry`.
pub fn register_pty_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("pty"),
        version: String::from("0.1.0"),
        description: String::from(
            "VMO-transport Ring-3 pseudo-terminal (PTY) master/slave ANSI streams and TUI spawning",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("open"),
                description: String::from("Allocate a new Ring-3 PTY master/slave session"),
                required_action: ActionMask::CREATE,
                params: vec![
                    pty_param(
                        "cols",
                        ParamType::U64,
                        false,
                        "Initial terminal columns (16..=240)",
                    ),
                    pty_param(
                        "rows",
                        ParamType::U64,
                        false,
                        "Initial terminal rows (4..=120)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("spawn"),
                description: String::from("Launch an isolated Ring-3 TUI binary attached to a PTY"),
                required_action: ActionMask::CREATE,
                params: vec![
                    pty_param("pty_id", ParamType::U64, true, "Target PTY identifier"),
                    pty_param(
                        "program",
                        ParamType::Str,
                        true,
                        "Absolute ELF path (e.g. /bin/edit.elf)",
                    ),
                    pty_param(
                        "args",
                        ParamType::Str,
                        false,
                        "File to edit; the caller needs READ, WRITE and CREATE on it",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("bind_slave"),
                description: String::from(
                    "Admin: hand the slave side of a PTY to the child process spawned for it",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    pty_param("pty_id", ParamType::U64, true, "Target PTY identifier"),
                    pty_param("pid", ParamType::U64, true, "Child process identifier"),
                ],
            },
            ActionDesc {
                name: String::from("write"),
                description: String::from(
                    "Write raw ANSI/input bytes to master or slave side of a PTY",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    pty_param("pty_id", ParamType::U64, true, "Target PTY identifier"),
                    pty_param(
                        "role",
                        ParamType::Str,
                        true,
                        "Endpoint side: 'master' or 'slave'",
                    ),
                    pty_param("data", ParamType::Bytes, true, "Raw byte chunk (<= 12 KiB)"),
                ],
            },
            ActionDesc {
                name: String::from("read"),
                description: String::from("Drain pending bytes and live geometry from a PTY side"),
                required_action: ActionMask::READ,
                params: vec![
                    pty_param("pty_id", ParamType::U64, true, "Target PTY identifier"),
                    pty_param(
                        "role",
                        ParamType::Str,
                        true,
                        "Endpoint side: 'master' or 'slave'",
                    ),
                    pty_param(
                        "max_bytes",
                        ParamType::U64,
                        false,
                        "Maximum bytes to drain (<= 12 KiB)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("resize"),
                description: String::from(
                    "Update PTY terminal dimensions and increment resize_seq",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    pty_param("pty_id", ParamType::U64, true, "Target PTY identifier"),
                    pty_param("cols", ParamType::U64, true, "New column count (16..=240)"),
                    pty_param("rows", ParamType::U64, true, "New row count (4..=120)"),
                ],
            },
            ActionDesc {
                name: String::from("close"),
                description: String::from("Mark a PTY session closed and record slave exit code"),
                required_action: ActionMask::DELETE,
                params: vec![
                    pty_param("pty_id", ParamType::U64, true, "Target PTY identifier"),
                    pty_param("exit_code", ParamType::U64, false, "Child exit status code"),
                ],
            },
            ActionDesc {
                name: String::from("info"),
                description: String::from("Inspect live PTY geometry, byte counters, and state"),
                required_action: ActionMask::READ,
                params: vec![pty_param(
                    "pty_id",
                    ParamType::U64,
                    true,
                    "Target PTY identifier",
                )],
            },
        ],
    });
}

fn require_pty_id(req: &CallRequest) -> Result<u64, ExecFailure> {
    match req.arg("pty_id") {
        Some(Value::U64(v)) if *v > 0 => Ok(*v),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_pty_id",
        )),
    }
}

fn require_role(req: &CallRequest) -> Result<bool, ExecFailure> {
    match req.arg("role").and_then(Value::as_str) {
        Some("master") => Ok(true),
        Some("slave") => Ok(false),
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_pty_role",
        )),
    }
}

fn is_allowed_pty_program(path: &str) -> bool {
    matches!(path, "/bin/edit.elf")
}

/// Program and file named by a `pty.spawn` call. The child works on that file with rights
/// the caller must hold itself, so an omitted path is resolved here instead of in the child.
pub(crate) fn pty_spawn_target(req: &CallRequest) -> Result<(&str, String), ExecFailure> {
    let program = req
        .arg("program")
        .and_then(Value::as_str)
        .filter(|path| is_allowed_pty_program(path))
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "unsupported_pty_program"))?;
    let path = match req.arg("args").and_then(Value::as_str) {
        None | Some("") => DEFAULT_PTY_EDIT_PATH,
        Some(path) => path,
    };
    Ok((program, launch_path(path, "invalid_pty_args")?))
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_pty_open(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cols = req
            .arg("cols")
            .and_then(Value::as_u64)
            .unwrap_or(80)
            .clamp(16, 240) as u16;
        let rows = req
            .arg("rows")
            .and_then(Value::as_u64)
            .unwrap_or(24)
            .clamp(4, 120) as u16;
        let (pty_id, cols, rows) = self
            .pty
            .open(caller.subject.pid, cols, rows)
            .map_err(|e| ExecFailure::with_detail(e, "pty_table_full"))?;
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("cols"), Value::U64(u64::from(cols))),
            (String::from("rows"), Value::U64(u64::from(rows))),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    pub(crate) fn exec_pty_spawn(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pty_id = require_pty_id(req)?;
        let (program, path) = pty_spawn_target(req)?;

        let Some(sess) = self.pty.find(pty_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pty_not_found",
            ));
        };
        sess.check_role(caller, true)?;
        if sess.closed {
            return Err(ExecFailure::with_detail(RBusError::Invalid, "pty_closed"));
        }
        if sess.slave_pid.is_some() {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "pty_already_bound",
            ));
        }
        if let Some(pending) = &self.pty.pending_spawn
            && (pending.owner_pid != caller.subject.pid || pending.pty_id != pty_id)
        {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "pty_spawn_already_pending",
            ));
        }
        let sess = self.pty.find_mut(pty_id).expect("checked above");
        sess.program = String::from(program);
        let cols = sess.cols;
        let rows = sess.rows;
        self.pty.pending_spawn = Some(PendingPtySpawn {
            pty_id,
            owner_pid: caller.subject.pid,
            elf_path: String::from(program),
            args: path,
            cols,
            rows,
        });
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("program"), Value::Str(String::from(program))),
            (String::from("queued"), Value::Bool(true)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    pub(crate) fn exec_pty_write(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pty_id = require_pty_id(req)?;
        let is_master = require_role(req)?;
        let data: &[u8] = match req.arg("data") {
            Some(Value::Bytes(b)) if b.len() <= MAX_PTY_CHUNK_BYTES => b.as_slice(),
            Some(Value::Str(s)) if s.len() <= MAX_PTY_CHUNK_BYTES => s.as_bytes(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pty_data",
                ));
            }
        };
        let Some(sess) = self.pty.find_mut(pty_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pty_not_found",
            ));
        };
        sess.check_role(caller, is_master)?;
        if sess.closed {
            return Err(ExecFailure::with_detail(RBusError::Invalid, "pty_closed"));
        }
        let (buf, cap, counter) = if is_master {
            (
                &mut sess.master_to_slave,
                MAX_MASTER_TO_SLAVE_BYTES,
                &mut sess.bytes_in,
            )
        } else {
            (
                &mut sess.slave_to_master,
                MAX_SLAVE_TO_MASTER_BYTES,
                &mut sess.bytes_out,
            )
        };
        let avail = cap.saturating_sub(buf.len());
        let written = data.len().min(avail);
        buf.extend(&data[..written]);
        *counter = counter.saturating_add(written as u64);

        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("written"), Value::U64(written as u64)),
            (String::from("closed"), Value::Bool(sess.closed)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    pub(crate) fn exec_pty_read(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pty_id = require_pty_id(req)?;
        let is_master = require_role(req)?;
        let max_bytes = req
            .arg("max_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(MAX_PTY_CHUNK_BYTES as u64)
            .clamp(1, MAX_PTY_CHUNK_BYTES as u64) as usize;

        let Some(sess) = self.pty.find_mut(pty_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pty_not_found",
            ));
        };
        sess.check_role(caller, is_master)?;
        let buf = if is_master {
            &mut sess.slave_to_master
        } else {
            &mut sess.master_to_slave
        };
        let take = buf.len().min(max_bytes);
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            if let Some(b) = buf.pop_front() {
                out.push(b);
            }
        }
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("data"), Value::Bytes(out)),
            (String::from("cols"), Value::U64(u64::from(sess.cols))),
            (String::from("rows"), Value::U64(u64::from(sess.rows))),
            (String::from("resize_seq"), Value::U64(sess.resize_seq)),
            (String::from("closed"), Value::Bool(sess.closed)),
            (String::from("exit_code"), Value::U64(sess.exit_code)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    pub(crate) fn exec_pty_resize(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pty_id = require_pty_id(req)?;
        let cols = match req.arg("cols").and_then(Value::as_u64) {
            Some(c) if (16..=240).contains(&c) => c as u16,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pty_cols",
                ));
            }
        };
        let rows = match req.arg("rows").and_then(Value::as_u64) {
            Some(r) if (4..=120).contains(&r) => r as u16,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pty_rows",
                ));
            }
        };
        let Some(sess) = self.pty.find_mut(pty_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pty_not_found",
            ));
        };
        sess.check_role(caller, true)?;
        if sess.cols != cols || sess.rows != rows {
            sess.cols = cols;
            sess.rows = rows;
            sess.resize_seq = sess.resize_seq.saturating_add(1);
        }
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("cols"), Value::U64(u64::from(sess.cols))),
            (String::from("rows"), Value::U64(u64::from(sess.rows))),
            (String::from("resize_seq"), Value::U64(sess.resize_seq)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    pub(crate) fn exec_pty_close(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pty_id = require_pty_id(req)?;
        let exit_code = req.arg("exit_code").and_then(Value::as_u64).unwrap_or(0);
        let Some(sess) = self.pty.find_mut(pty_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pty_not_found",
            ));
        };
        sess.check_either_role(caller)?;
        sess.closed = true;
        sess.exit_code = exit_code;
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("closed"), Value::Bool(true)),
            (String::from("exit_code"), Value::U64(exit_code)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    /// Hands the slave side to the process `supervisor` spawned for it, once per session.
    pub(crate) fn exec_pty_bind_slave(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let pty_id = require_pty_id(req)?;
        let pid = req
            .arg("pid")
            .and_then(Value::as_u64)
            .filter(|&pid| pid > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_pid"))?;
        let sess = self
            .pty
            .find_mut(pty_id)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "pty_not_found"))?;
        if sess.closed || sess.slave_pid.is_some() {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "pty_slave_already_bound",
            ));
        }
        sess.slave_pid = Some(pid);
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("bound"), Value::Bool(true)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }

    pub(crate) fn exec_pty_info(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let pty_id = require_pty_id(req)?;
        let Some(sess) = self.pty.find(pty_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pty_not_found",
            ));
        };
        sess.check_either_role(caller)?;
        let payload = Value::Map(vec![
            (String::from("pty_id"), Value::U64(sess.id)),
            (String::from("owner_pid"), Value::U64(sess.owner_pid)),
            (String::from("cols"), Value::U64(u64::from(sess.cols))),
            (String::from("rows"), Value::U64(u64::from(sess.rows))),
            (String::from("resize_seq"), Value::U64(sess.resize_seq)),
            (String::from("program"), Value::Str(sess.program.clone())),
            (String::from("closed"), Value::Bool(sess.closed)),
            (String::from("exit_code"), Value::U64(sess.exit_code)),
            (String::from("bytes_in"), Value::U64(sess.bytes_in)),
            (String::from("bytes_out"), Value::U64(sess.bytes_out)),
        ]);
        Ok((None, payload, String::from("service:pty")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(1, 1),
        is_admin: true,
    };
    const TERM: CallerContext = CallerContext {
        subject: SubjectId::new(1, 20),
        is_admin: false,
    };
    const SLAVE: CallerContext = CallerContext {
        subject: SubjectId::new(1, 21),
        is_admin: false,
    };
    const OTHER: CallerContext = CallerContext {
        subject: SubjectId::new(1, 22),
        is_admin: false,
    };

    fn grant_pty(engine: &mut BrokerEngine<MockFs>, ctx: CallerContext, mask: ActionMask) {
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: ctx.subject,
                    scope: ResourceScope::service("pty").unwrap(),
                    actions: mask,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(10_000),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
    }

    fn pty_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("pty"),
            action: String::from(action),
            resource: String::from("service:pty"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn pty_master_slave_bidirectional_streams_resize_and_owner_isolation() {
        let mut engine = BrokerEngine::new(MockFs::new());
        grant_pty(
            &mut engine,
            TERM,
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        );
        grant_pty(
            &mut engine,
            SLAVE,
            ActionMask::READ | ActionMask::WRITE | ActionMask::DELETE,
        );
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: TERM.subject,
                    scope: ResourceScope::workspace("/work").unwrap(),
                    actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: None,
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
        grant_pty(&mut engine, OTHER, ActionMask::READ | ActionMask::WRITE);

        // Open PTY from TERM (pid 20)
        let open = engine.handle_call(
            TERM,
            &pty_call(
                "open",
                vec![
                    (String::from("cols"), Value::U64(78)),
                    (String::from("rows"), Value::U64(22)),
                ],
            ),
            2,
        );
        assert_eq!(open.status, Ok(()));
        let id = open.payload.get("pty_id").and_then(Value::as_u64).unwrap();
        assert_eq!(id, 1);

        // Spawn allowlisted /bin/edit.elf queues pending spawn for supervisor
        let sp = engine.handle_call(
            TERM,
            &pty_call(
                "spawn",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (
                        String::from("program"),
                        Value::Str(String::from("/bin/edit.elf")),
                    ),
                    (
                        String::from("args"),
                        Value::Str(String::from("/work/demo.txt")),
                    ),
                ],
            ),
            3,
        );
        assert_eq!(sp.status, Ok(()));
        assert!(engine.pty.has_pending_spawn());

        // Non-owner cannot read/write master side
        let bad_master = engine.handle_call(
            OTHER,
            &pty_call(
                "read",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("role"), Value::Str(String::from("master"))),
                ],
            ),
            4,
        );
        assert_eq!(bad_master.status, Err(RBusError::Denied));

        // Supervisor hands the slave side to the child it spawned.
        assert_eq!(engine.handle_call(ADMIN, &bind(id, 21), 4).status, Ok(()));

        // Master writes keystrokes -> slave reads them
        let w = engine.handle_call(
            TERM,
            &pty_call(
                "write",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("role"), Value::Str(String::from("master"))),
                    (String::from("data"), Value::Bytes(b"abc\x13".to_vec())),
                ],
            ),
            5,
        );
        assert_eq!(w.status, Ok(()));

        // Resize increments resize_seq
        let rs = engine.handle_call(
            TERM,
            &pty_call(
                "resize",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("cols"), Value::U64(100)),
                    (String::from("rows"), Value::U64(30)),
                ],
            ),
            6,
        );
        assert_eq!(rs.status, Ok(()));
        assert_eq!(
            rs.payload.get("resize_seq").and_then(Value::as_u64),
            Some(2)
        );

        let sr = engine.handle_call(
            SLAVE,
            &pty_call(
                "read",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("role"), Value::Str(String::from("slave"))),
                ],
            ),
            7,
        );
        assert_eq!(sr.status, Ok(()));
        assert_eq!(sr.payload.get("cols").and_then(Value::as_u64), Some(100));
        assert_eq!(sr.payload.get("rows").and_then(Value::as_u64), Some(30));
        assert_eq!(
            sr.payload.get("resize_seq").and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            sr.payload.get("data"),
            Some(&Value::Bytes(b"abc\x13".to_vec()))
        );

        // Slave writes ANSI frame -> master reads it, then slave closes cleanly
        let sw = engine.handle_call(
            SLAVE,
            &pty_call(
                "write",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("role"), Value::Str(String::from("slave"))),
                    (String::from("data"), Value::Bytes(b"\x1b[2JHello".to_vec())),
                ],
            ),
            8,
        );
        assert_eq!(sw.status, Ok(()));
        let cl = engine.handle_call(
            SLAVE,
            &pty_call(
                "close",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("exit_code"), Value::U64(0)),
                ],
            ),
            9,
        );
        assert_eq!(cl.status, Ok(()));

        let mr = engine.handle_call(
            TERM,
            &pty_call(
                "read",
                vec![
                    (String::from("pty_id"), Value::U64(id)),
                    (String::from("role"), Value::Str(String::from("master"))),
                ],
            ),
            10,
        );
        assert_eq!(mr.status, Ok(()));
        assert_eq!(
            mr.payload.get("closed").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            mr.payload.get("data"),
            Some(&Value::Bytes(b"\x1b[2JHello".to_vec()))
        );
    }

    fn role_call(action: &str, id: u64, role: &str) -> CallRequest {
        pty_call(
            action,
            vec![
                (String::from("pty_id"), Value::U64(id)),
                (String::from("role"), Value::Str(String::from(role))),
                (String::from("data"), Value::Bytes(b"x".to_vec())),
            ],
        )
    }

    fn bind(id: u64, pid: u64) -> CallRequest {
        pty_call(
            "bind_slave",
            vec![
                (String::from("pty_id"), Value::U64(id)),
                (String::from("pid"), Value::U64(pid)),
            ],
        )
    }

    #[test]
    fn slave_side_belongs_to_the_process_bound_by_the_supervisor() {
        let mut engine = BrokerEngine::new(MockFs::new());
        for who in [TERM, SLAVE, OTHER] {
            grant_pty(
                &mut engine,
                who,
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            );
        }
        assert_eq!(
            engine
                .handle_call(TERM, &pty_call("open", vec![]), 2)
                .status,
            Ok(())
        );
        // Unbound: the slave side is closed to every non-administrator, owner included.
        for who in [TERM, SLAVE, OTHER] {
            for action in ["read", "write"] {
                assert_eq!(
                    engine
                        .handle_call(who, &role_call(action, 1, "slave"), 3)
                        .status,
                    Err(RBusError::Denied),
                    "{action} by {who:?}"
                );
            }
        }
        assert_eq!(
            engine.handle_call(OTHER, &bind(1, 22), 4).status,
            Err(RBusError::Denied)
        );
        assert_eq!(engine.handle_call(ADMIN, &bind(1, 21), 5).status, Ok(()));
        for action in ["read", "write"] {
            assert_eq!(
                engine
                    .handle_call(SLAVE, &role_call(action, 1, "slave"), 6)
                    .status,
                Ok(())
            );
        }
        // A bystander can neither watch, type into, inspect nor close the session.
        for req in [
            role_call("read", 1, "slave"),
            role_call("write", 1, "slave"),
            role_call("info", 1, ""),
            role_call("close", 1, ""),
        ] {
            assert_eq!(
                engine.handle_call(OTHER, &req, 7).status,
                Err(RBusError::Denied),
                "{}",
                req.action
            );
        }
        for who in [TERM, SLAVE] {
            assert_eq!(
                engine.handle_call(who, &role_call("info", 1, ""), 8).status,
                Ok(())
            );
        }
        assert_eq!(
            engine
                .handle_call(SLAVE, &role_call("close", 1, ""), 9)
                .status,
            Ok(())
        );
    }

    #[test]
    fn a_departed_slave_closes_the_session_and_cannot_be_replaced() {
        let mut engine = BrokerEngine::new(MockFs::new());
        for who in [TERM, SLAVE] {
            grant_pty(
                &mut engine,
                who,
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            );
        }
        engine.handle_call(TERM, &pty_call("open", vec![]), 2);
        engine.handle_call(ADMIN, &bind(1, 21), 3);
        assert_eq!(
            engine
                .handle_call(SLAVE, &role_call("write", 1, "slave"), 4)
                .status,
            Ok(())
        );
        engine.client_disconnected(SLAVE.subject);
        assert_eq!(
            engine
                .handle_call(SLAVE, &role_call("read", 1, "slave"), 5)
                .status,
            Err(RBusError::Revoked)
        );
        assert_eq!(
            engine.handle_call(ADMIN, &bind(1, 21), 6).status,
            Err(RBusError::Conflict)
        );
        // The terminal still drains the last output and sees the end of the session.
        let last = engine.handle_call(TERM, &role_call("read", 1, "master"), 7);
        assert_eq!(last.payload.get("data"), Some(&Value::Bytes(b"x".to_vec())));
        assert_eq!(last.payload.get("closed"), Some(&Value::Bool(true)));

        engine.client_disconnected(TERM.subject);
        assert_eq!(
            engine
                .handle_call(TERM, &role_call("info", 1, ""), 8)
                .status,
            Err(RBusError::Revoked)
        );
        assert_eq!(
            engine
                .handle_call(ADMIN, &role_call("info", 1, ""), 9)
                .status,
            Err(RBusError::NotFound)
        );
    }
}
