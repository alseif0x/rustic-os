// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Ring-3 QuickJS isolated DOM worker queue and `RBus` `js.*` service.
//!
//! Coordinates least-privilege, process-isolated ES2023+ script execution for `browser-tab`:
//! - `browser-tab` (holding `service:js` `READ | WRITE`) submits serialized DOM job JSON via
//!   `js.submit_job` and polls completion via `js.poll_result` (strictly owner-PID scoped).
//! - `supervisor` (Admin) advertises `/apps/qjs.elf` availability via `js.set_worker_available`
//!   and drains pending spawns via `js.poll_spawn`, spawning `/apps/qjs.elf --dom-bridge <id>`
//!   with ONLY `service:js` (`READ | WRITE`) and ZERO VFS, network, UI, or device authority.
//! - The QuickJS worker claims its single job via `js.claim_job` and returns DOM mutations via
//!   `js.complete_job`.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess};

/// Maximum concurrent queued or completed QuickJS DOM jobs retained by the broker.
pub const MAX_JS_JOBS: usize = 8;
/// Maximum UTF-8 JSON bytes accepted for a QuickJS job payload or completion result.
pub const MAX_JS_PAYLOAD_BYTES: usize = 49_152;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsJobState {
    Pending,
    Claimed,
    Done,
}

struct JsJobEntry {
    id: u64,
    owner_pid: u64,
    payload: String,
    result: String,
    state: JsJobState,
}

/// Bounded in-memory queue coordinating browser tabs, `supervisor`, and QuickJS workers.
pub struct JsJobQueue {
    worker_available: bool,
    next_id: u64,
    jobs: Vec<JsJobEntry>,
    pending_spawns: VecDeque<u64>,
}

impl Default for JsJobQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl JsJobQueue {
    pub fn new() -> Self {
        Self {
            worker_available: false,
            next_id: 1,
            jobs: Vec::new(),
            pending_spawns: VecDeque::new(),
        }
    }

    pub fn set_worker_available(&mut self, available: bool) {
        self.worker_available = available;
    }

    pub fn worker_available(&self) -> bool {
        self.worker_available
    }

    pub fn submit(&mut self, owner_pid: u64, payload: String) -> Result<u64, RBusError> {
        if !self.worker_available {
            return Err(RBusError::Unsupported);
        }
        if payload.is_empty() || payload.len() > MAX_JS_PAYLOAD_BYTES {
            return Err(RBusError::Invalid);
        }
        if self.jobs.len() >= MAX_JS_JOBS
            && let Some(pos) = self.jobs.iter().position(|j| j.state == JsJobState::Done)
        {
            self.jobs.remove(pos);
        }
        if self.jobs.len() >= MAX_JS_JOBS {
            return Err(RBusError::Full);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1).max(1);
        self.jobs.push(JsJobEntry {
            id,
            owner_pid,
            payload,
            result: String::new(),
            state: JsJobState::Pending,
        });
        self.pending_spawns.push_back(id);
        Ok(id)
    }

    pub fn take_pending_spawn(&mut self) -> Option<u64> {
        while let Some(id) = self.pending_spawns.pop_front() {
            if self
                .jobs
                .iter()
                .any(|j| j.id == id && j.state == JsJobState::Pending)
            {
                return Some(id);
            }
        }
        None
    }

    pub fn claim(&mut self, job_id: u64) -> Result<String, RBusError> {
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == job_id) else {
            return Err(RBusError::NotFound);
        };
        if job.state != JsJobState::Pending {
            return Err(RBusError::Conflict);
        }
        job.state = JsJobState::Claimed;
        Ok(core::mem::take(&mut job.payload))
    }

    pub fn complete(&mut self, job_id: u64, result: String) -> Result<(), RBusError> {
        if result.is_empty() || result.len() > MAX_JS_PAYLOAD_BYTES {
            return Err(RBusError::Invalid);
        }
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == job_id) else {
            return Err(RBusError::NotFound);
        };
        if job.state != JsJobState::Claimed {
            return Err(RBusError::Conflict);
        }
        job.result = result;
        job.state = JsJobState::Done;
        Ok(())
    }

    pub fn poll_result(
        &mut self,
        job_id: u64,
        caller_pid: u64,
        is_admin: bool,
    ) -> Result<Option<String>, RBusError> {
        let Some(pos) = self.jobs.iter().position(|j| j.id == job_id) else {
            return Err(RBusError::NotFound);
        };
        if !is_admin && self.jobs[pos].owner_pid != caller_pid {
            return Err(RBusError::Denied);
        }
        if self.jobs[pos].state == JsJobState::Done {
            let done = self.jobs.remove(pos);
            Ok(Some(done.result))
        } else {
            Ok(None)
        }
    }
}

fn js_param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the first-party `js` isolated worker bridge schema on `registry`.
pub fn register_js_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("js"),
        version: String::from("0.1.0"),
        description: String::from(
            "Isolated Ring-3 QuickJS ES2023+ DOM script worker bridge for RusticBrowser",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("set_worker_available"),
                description: String::from(
                    "Admin: advertise whether /apps/qjs.elf is installed for isolated JS workers",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![js_param(
                    "available",
                    ParamType::Bool,
                    true,
                    "Whether /apps/qjs.elf is present on RusticFS",
                )],
            },
            ActionDesc {
                name: String::from("poll_spawn"),
                description: String::from(
                    "Admin: dequeue the next QuickJS DOM worker job_id for supervisor to spawn",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("submit_job"),
                description: String::from(
                    "Queue an isolated QuickJS DOM evaluation job for the calling browser tab",
                ),
                required_action: ActionMask::WRITE,
                params: vec![js_param(
                    "payload",
                    ParamType::Str,
                    true,
                    "Serialized JSON DOM + script payload (<= 48 KiB)",
                )],
            },
            ActionDesc {
                name: String::from("poll_result"),
                description: String::from(
                    "Poll and consume a completed QuickJS DOM evaluation result (owner-PID scoped)",
                ),
                required_action: ActionMask::READ,
                params: vec![js_param(
                    "job_id",
                    ParamType::U64,
                    true,
                    "Job identifier returned by js.submit_job",
                )],
            },
            ActionDesc {
                name: String::from("claim_job"),
                description: String::from(
                    "Worker: claim a single pending QuickJS DOM job payload by job_id",
                ),
                required_action: ActionMask::READ,
                params: vec![js_param(
                    "job_id",
                    ParamType::U64,
                    true,
                    "Assigned QuickJS worker job identifier",
                )],
            },
            ActionDesc {
                name: String::from("complete_job"),
                description: String::from(
                    "Worker: submit serialized JSON DOM mutation result for a claimed job",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    js_param(
                        "job_id",
                        ParamType::U64,
                        true,
                        "Claimed QuickJS worker job identifier",
                    ),
                    js_param(
                        "result",
                        ParamType::Str,
                        true,
                        "Serialized JSON DOM result payload (<= 48 KiB)",
                    ),
                ],
            },
        ],
    });
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_js_set_worker_available(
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
        let available = match req.arg("available") {
            Some(Value::Bool(b)) => *b,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_available",
                ));
            }
        };
        self.js.set_worker_available(available);
        Ok((
            None,
            Value::Map(vec![(String::from("available"), Value::Bool(available))]),
            String::from("service:js"),
        ))
    }

    pub(crate) fn exec_js_poll_spawn(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let job_id = self.js.take_pending_spawn().unwrap_or(0);
        Ok((
            None,
            Value::Map(vec![(String::from("job_id"), Value::U64(job_id))]),
            String::from("service:js"),
        ))
    }

    pub(crate) fn exec_js_submit_job(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let payload = match req.arg("payload") {
            Some(Value::Str(s)) if !s.is_empty() => s.clone(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_payload",
                ));
            }
        };
        let job_id = self
            .js
            .submit(caller.subject.pid, payload)
            .map_err(|err| match err {
                RBusError::Unsupported => {
                    ExecFailure::with_detail(RBusError::Unsupported, "quickjs_unavailable")
                }
                other => ExecFailure::from_err(other),
            })?;
        Ok((
            None,
            Value::Map(vec![(String::from("job_id"), Value::U64(job_id))]),
            String::from("service:js"),
        ))
    }

    pub(crate) fn exec_js_poll_result(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let Some(job_id) = req.arg("job_id").and_then(Value::as_u64).filter(|&i| i > 0) else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_job_id",
            ));
        };
        let polled = self
            .js
            .poll_result(job_id, caller.subject.pid, caller.is_admin)
            .map_err(ExecFailure::from_err)?;
        let (ready, result) = match polled {
            Some(res) => (true, res),
            None => (false, String::new()),
        };
        Ok((
            None,
            Value::Map(vec![
                (String::from("ready"), Value::Bool(ready)),
                (String::from("result"), Value::Str(result)),
            ]),
            String::from("service:js"),
        ))
    }

    pub(crate) fn exec_js_claim_job(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let Some(job_id) = req.arg("job_id").and_then(Value::as_u64).filter(|&i| i > 0) else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_job_id",
            ));
        };
        let payload = self.js.claim(job_id).map_err(ExecFailure::from_err)?;
        Ok((
            None,
            Value::Map(vec![(String::from("payload"), Value::Str(payload))]),
            String::from("service:js"),
        ))
    }

    pub(crate) fn exec_js_complete_job(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let Some(job_id) = req.arg("job_id").and_then(Value::as_u64).filter(|&i| i > 0) else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_job_id",
            ));
        };
        let result = match req.arg("result") {
            Some(Value::Str(s)) if !s.is_empty() => s.clone(),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_result",
                ));
            }
        };
        self.js
            .complete(job_id, result)
            .map_err(ExecFailure::from_err)?;
        Ok((
            None,
            Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
            String::from("service:js"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    fn call_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("js"),
            action: String::from(action),
            resource: String::from("service:js"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    #[test]
    fn js_worker_lifecycle_enforces_availability_single_claim_and_owner_isolation() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let admin = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 2),
            is_admin: true,
        };
        let tab_a = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 31),
            is_admin: false,
        };
        let tab_b = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 32),
            is_admin: false,
        };
        let worker = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 40),
            is_admin: false,
        };

        for subj in [tab_a.subject, tab_b.subject, worker.subject] {
            engine
                .handle_grant_issue(
                    admin,
                    GrantIssuePayload {
                        subject: subj,
                        scope: ResourceScope::Service(String::from("js")),
                        actions: ActionMask::READ | ActionMask::WRITE,
                        autonomy: AutonomyMode::Delegated,
                        confirmation: ConfirmationPolicy::None,
                        expires_tick: None,
                        snapshot_name: None,
                    },
                    1,
                )
                .unwrap();
        }

        // Before supervisor enables QuickJS, submit_job returns Unsupported ("quickjs_unavailable").
        let unavail = engine.handle_call(
            tab_a,
            &call_req(
                "submit_job",
                vec![(String::from("payload"), Value::Str(String::from("{}")))],
            ),
            2,
        );
        assert_eq!(unavail.status, Err(RBusError::Unsupported));

        // Non-admin cannot toggle worker availability or poll spawns.
        assert_eq!(
            engine
                .handle_call(
                    tab_a,
                    &call_req(
                        "set_worker_available",
                        vec![(String::from("available"), Value::Bool(true))],
                    ),
                    3,
                )
                .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            engine
                .handle_call(tab_a, &call_req("poll_spawn", Vec::new()), 4)
                .status,
            Err(RBusError::Denied)
        );

        // Admin enables worker availability.
        let enable = engine.handle_call(
            admin,
            &call_req(
                "set_worker_available",
                vec![(String::from("available"), Value::Bool(true))],
            ),
            5,
        );
        assert_eq!(enable.status, Ok(()));

        // Tab A submits a job, supervisor dequeues spawn id, worker claims once and completes.
        let sub = engine.handle_call(
            tab_a,
            &call_req(
                "submit_job",
                vec![(
                    String::from("payload"),
                    Value::Str(String::from("{\"origin\":\"https://a.test:443\"}")),
                )],
            ),
            6,
        );
        assert_eq!(sub.status, Ok(()));
        let job_id = sub.payload.get("job_id").and_then(Value::as_u64).unwrap();
        assert_eq!(job_id, 1);

        let spawn = engine.handle_call(admin, &call_req("poll_spawn", Vec::new()), 7);
        assert_eq!(spawn.payload.get("job_id").and_then(Value::as_u64), Some(1));
        let spawn_idle = engine.handle_call(admin, &call_req("poll_spawn", Vec::new()), 8);
        assert_eq!(
            spawn_idle.payload.get("job_id").and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(spawn_idle.audit_seq, 0, "idle poll_spawn skips audit flood");

        // Tab B cannot poll Tab A's job result!
        let cross_poll = engine.handle_call(
            tab_b,
            &call_req("poll_result", vec![(String::from("job_id"), Value::U64(1))]),
            9,
        );
        assert_eq!(cross_poll.status, Err(RBusError::Denied));

        // Worker claims job once; second claim fails with Conflict.
        let claimed = engine.handle_call(
            worker,
            &call_req("claim_job", vec![(String::from("job_id"), Value::U64(1))]),
            10,
        );
        assert_eq!(claimed.status, Ok(()));
        assert!(
            claimed
                .payload
                .get("payload")
                .and_then(Value::as_str)
                .unwrap()
                .contains("a.test")
        );
        let double_claim = engine.handle_call(
            worker,
            &call_req("claim_job", vec![(String::from("job_id"), Value::U64(1))]),
            11,
        );
        assert_eq!(double_claim.status, Err(RBusError::Conflict));

        // While claimed, Tab A's poll returns ready=false (and skips audit flood).
        let pending = engine.handle_call(
            tab_a,
            &call_req("poll_result", vec![(String::from("job_id"), Value::U64(1))]),
            12,
        );
        assert_eq!(pending.status, Ok(()));
        assert_eq!(
            pending.payload.get("ready").and_then(Value::as_bool),
            Some(false)
        );
        assert_eq!(pending.audit_seq, 0);

        // Worker completes job; Tab A consumes the result cleanly.
        let done = engine.handle_call(
            worker,
            &call_req(
                "complete_job",
                vec![
                    (String::from("job_id"), Value::U64(1)),
                    (
                        String::from("result"),
                        Value::Str(String::from(
                            "{\"ok\":true,\"engine\":\"quickjs-2026-06-04\"}",
                        )),
                    ),
                ],
            ),
            13,
        );
        assert_eq!(done.status, Ok(()));

        let fetched = engine.handle_call(
            tab_a,
            &call_req("poll_result", vec![(String::from("job_id"), Value::U64(1))]),
            14,
        );
        assert_eq!(fetched.status, Ok(()));
        assert_eq!(
            fetched.payload.get("ready").and_then(Value::as_bool),
            Some(true)
        );
        assert!(
            fetched
                .payload
                .get("result")
                .and_then(Value::as_str)
                .unwrap()
                .contains("quickjs-2026-06-04")
        );
    }
}
