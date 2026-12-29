// SPDX-License-Identifier: Apache-2.0
//! Integration tests covering all `#338` Personal API acceptance criteria:
//! - Cross-binding parity (`RustNative`, `ShellCli`, `HostPythonAdapter`) producing
//!   byte-identical workspace summary output, identical structured error codes, identical
//!   cancellation semantics, and accurate caller attribution;
//! - Post-discovery grant expiration / revocation failing closed with zero writes;
//! - Private administrative surface rejection (`AdminSurfacePrivate`) and `ADR-0007`
//!   protected approval preservation (`ApprovalRequired`);
//! - Live service minor upgrade compatibility (`1.0` -> `1.2`) and major upgrade
//!   recoverable failure (`1.0` -> `2.0`);
//! - Async jobs (`start_job`, `poll_progress`, `cancel_job`, `Deadline`), 16 KiB payload
//!   ceiling enforcement, `#[repr(C)]` C ABI descriptor layout, and facade overhead vs
//!   direct `CallRequest` SDK calls.

use std::collections::BTreeMap;
use std::time::Instant;

use rustic_rbus::{
    ActionDesc, ActionMask, AuditLog, AuditOutcome, AuthorityTable, AutonomyMode, CallRequest,
    CallResponse, ConfirmationPolicy, ParamDesc, ParamType, RBusError, ResourceScope,
    SchemaRegistry, ServiceDesc, SubjectId, Value,
};
use rustic_sdk::personal_api::{
    BindingKind, CallerIdentity, Deadline, ExecutionDomain, JobState, MAX_PERSONAL_PAYLOAD_BYTES,
    PERSONAL_API_ABI_MAJOR, PERSONAL_API_ABI_MINOR, PERSONAL_API_SCHEMA, PersonalApi, PersonalBus,
    RUSTIC_PERSONAL_VER_EXACT, RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER, RusticPersonalErrorCode,
    RusticPersonalJobState, RusticPersonalProgress, RusticPersonalVersion, ScopedHandle,
    TypedParamMap, VersionCompatibility, WorkspaceSummaryRequest, is_allowed_personal_action,
    measure_facade_overhead, negotiate_version, run_workspace_summary_workflow,
};

const BOOT_GEN: u64 = 1;

#[derive(Clone, Debug)]
struct JobRecord {
    owner_pid: u64,
    service: String,
    action: String,
    resource: String,
    state: JobState,
    percent: u8,
    phase: String,
    message: String,
    poll_count: u8,
    deadline_tick: Option<u64>,
}

/// Deterministic in-memory `RBus`-backed broker harness implementing [`PersonalBus`]
/// using the real `rustic_rbus::AuthorityTable`, `SchemaRegistry`, and `AuditLog`.
struct MockPersonalBroker {
    schema: SchemaRegistry,
    authority: AuthorityTable,
    audit: AuditLog,
    files: BTreeMap<String, (String, u64)>,
    jobs: BTreeMap<u64, JobRecord>,
    next_job_id: u64,
    tick: u64,
    server_major: u16,
    server_minor: u16,
    active_caller: Option<CallerIdentity>,
    write_count: usize,
    attributed_calls: Vec<(u64, String, String, String, String, String)>,
}

impl MockPersonalBroker {
    fn new() -> Self {
        let mut schema = SchemaRegistry::new();
        schema.register(ServiceDesc {
            name: String::from("vfs"),
            version: String::from("1.0.0"),
            description: String::from("Scoped workspace file service"),
            actions: vec![
                ActionDesc {
                    name: String::from("read"),
                    description: String::from("Read UTF-8 file contents"),
                    required_action: ActionMask::READ,
                    params: vec![
                        param("path", ParamType::Str, true),
                        param("mission_id", ParamType::U64, false),
                    ],
                },
                ActionDesc {
                    name: String::from("write"),
                    description: String::from("Write UTF-8 file contents"),
                    required_action: ActionMask::WRITE,
                    params: vec![
                        param("path", ParamType::Str, true),
                        param("content", ParamType::Str, true),
                        param("mission_id", ParamType::U64, false),
                    ],
                },
                ActionDesc {
                    name: String::from("vault_unlock"),
                    description: String::from("Private vault unlock"),
                    required_action: ActionMask::WRITE,
                    params: vec![param("passphrase", ParamType::Str, true)],
                },
            ],
        });
        schema.register(ServiceDesc {
            name: String::from("sys"),
            version: String::from("1.0.0"),
            description: String::from("Private OS administration"),
            actions: vec![
                ActionDesc {
                    name: String::from("power_off"),
                    description: String::from("ACPI power off"),
                    required_action: ActionMask::ADMIN,
                    params: vec![],
                },
                ActionDesc {
                    name: String::from("reboot"),
                    description: String::from("System reboot"),
                    required_action: ActionMask::ADMIN,
                    params: vec![],
                },
            ],
        });
        schema.register(ServiceDesc {
            name: String::from("pkg"),
            version: String::from("1.0.0"),
            description: String::from("Package service"),
            actions: vec![
                ActionDesc {
                    name: String::from("list"),
                    description: String::from("List installed packages"),
                    required_action: ActionMask::READ,
                    params: vec![],
                },
                ActionDesc {
                    name: String::from("install"),
                    description: String::from("Install package (admin private)"),
                    required_action: ActionMask::ADMIN,
                    params: vec![param("path", ParamType::Str, true)],
                },
                ActionDesc {
                    name: String::from("remove"),
                    description: String::from("Remove package (admin private)"),
                    required_action: ActionMask::ADMIN,
                    params: vec![param("name", ParamType::Str, true)],
                },
            ],
        });
        schema.register(ServiceDesc {
            name: String::from("snap"),
            version: String::from("1.0.0"),
            description: String::from("Snapshot service"),
            actions: vec![
                ActionDesc {
                    name: String::from("list"),
                    description: String::from("List snapshots"),
                    required_action: ActionMask::READ,
                    params: vec![],
                },
                ActionDesc {
                    name: String::from("rollback"),
                    description: String::from("Rollback snapshot (admin private)"),
                    required_action: ActionMask::ROLLBACK,
                    params: vec![param("name", ParamType::Str, true)],
                },
            ],
        });
        schema.register(ServiceDesc {
            name: String::from("jobs"),
            version: String::from("1.0.0"),
            description: String::from("Asynchronous personal jobs"),
            actions: vec![
                ActionDesc {
                    name: String::from("start"),
                    description: String::from("Start async job"),
                    required_action: ActionMask::READ,
                    params: vec![
                        param("target_service", ParamType::Str, true),
                        param("target_action", ParamType::Str, true),
                        param("resource", ParamType::Str, true),
                        param("deadline_tick", ParamType::U64, false),
                    ],
                },
                ActionDesc {
                    name: String::from("poll"),
                    description: String::from("Poll async job progress"),
                    required_action: ActionMask::READ,
                    params: vec![param("job_id", ParamType::U64, true)],
                },
                ActionDesc {
                    name: String::from("cancel"),
                    description: String::from("Cancel async job"),
                    required_action: ActionMask::WRITE,
                    params: vec![param("job_id", ParamType::U64, true)],
                },
            ],
        });

        let mut files = BTreeMap::new();
        files.insert(
            String::from("/work/notes/roadmap.md"),
            (
                String::from(
                    "# Q4 Architecture Roadmap\nShip typed Personal API v1.\nKeep admin private.\n",
                ),
                1,
            ),
        );
        files.insert(
            String::from("/work/notes/standup.md"),
            (
                String::from(
                    "Daily standup: verify cross-binding parity.\nZero writes after expiry.\n",
                ),
                1,
            ),
        );
        files.insert(
            String::from("/work/private/secrets.txt"),
            (String::from("TOP SECRET OUTSIDE SCOPE\n"), 1),
        );

        Self {
            schema,
            authority: AuthorityTable::new(),
            audit: AuditLog::new(),
            files,
            jobs: BTreeMap::new(),
            next_job_id: 1,
            tick: 100,
            server_major: PERSONAL_API_ABI_MAJOR,
            server_minor: PERSONAL_API_ABI_MINOR,
            active_caller: None,
            write_count: 0,
            attributed_calls: Vec::new(),
        }
    }

    fn grant_workspace(
        &mut self,
        pid: u64,
        path: &str,
        actions: ActionMask,
        confirmation: ConfirmationPolicy,
        expires_tick: Option<u64>,
    ) -> rustic_rbus::GrantId {
        self.authority.issue_grant(
            SubjectId::new(BOOT_GEN, pid),
            ResourceScope::workspace(path).unwrap(),
            actions,
            AutonomyMode::Delegated,
            confirmation,
            self.tick,
            expires_tick,
            None,
        )
    }

    fn grant_service(
        &mut self,
        pid: u64,
        service: &str,
        actions: ActionMask,
        expires_tick: Option<u64>,
    ) -> rustic_rbus::GrantId {
        self.authority.issue_grant(
            SubjectId::new(BOOT_GEN, pid),
            ResourceScope::service(service).unwrap(),
            actions,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            self.tick,
            expires_tick,
            None,
        )
    }

    fn subject(&self) -> SubjectId {
        let pid = self.active_caller.as_ref().map_or(0, |c| c.subject_pid);
        SubjectId::new(BOOT_GEN, pid)
    }

    fn authorize_call(
        &mut self,
        service: &str,
        action: &str,
        resource: &str,
        required: ActionMask,
    ) -> Result<rustic_rbus::GrantId, RBusError> {
        let scope = if resource.starts_with('/') {
            ResourceScope::workspace(resource)?
        } else if let Some(svc) = resource.strip_prefix("service:") {
            ResourceScope::service(svc)?
        } else {
            ResourceScope::service(service)?
        };
        let subject = self.subject();
        match self
            .authority
            .authorize(subject, &scope, required, self.tick, false)
        {
            Ok(grant_id) => Ok(grant_id),
            Err(err) => {
                self.audit.record(
                    self.tick,
                    subject,
                    None,
                    service,
                    action,
                    resource,
                    AuditOutcome::from_error(err),
                    err.as_str(),
                );
                Err(err)
            }
        }
    }
}

impl PersonalBus for MockPersonalBroker {
    fn list_services(&mut self) -> Result<Vec<String>, RBusError> {
        Ok(self
            .schema
            .list_services()
            .into_iter()
            .map(String::from)
            .collect())
    }

    fn describe_service(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
        self.schema
            .describe(service)
            .cloned()
            .ok_or(RBusError::NotFound)
    }

    fn call_action(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.tick = self.tick.saturating_add(1);
        let caller = self
            .active_caller
            .clone()
            .unwrap_or_else(|| CallerIdentity::new(1, "unknown", BindingKind::RustNative));
        self.attributed_calls.push((
            caller.subject_pid,
            caller.principal_label.clone(),
            String::from(caller.binding_kind.as_str()),
            String::from(caller.execution_domain().as_str()),
            req.service.clone(),
            req.action.clone(),
        ));

        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read") => {
                let path = req
                    .arg("path")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let grant_id = match self.authorize_call("vfs", "read", path, ActionMask::READ) {
                    Ok(id) => id,
                    Err(err) => {
                        return Ok(CallResponse {
                            status: Err(err),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: self.audit.last_seq(),
                        });
                    }
                };
                let Some((content, ver)) = self.files.get(path).cloned() else {
                    return Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: self.audit.last_seq(),
                    });
                };
                let seq = self.audit.record(
                    self.tick,
                    self.subject(),
                    Some(grant_id),
                    "vfs",
                    "read",
                    path,
                    AuditOutcome::Allowed,
                    format!(
                        "binding={} domain={} principal={}",
                        caller.binding_kind.as_str(),
                        caller.execution_domain().as_str(),
                        caller.principal_label
                    ),
                );
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(ver),
                    payload: Value::Map(vec![
                        (String::from("content"), Value::Str(content)),
                        (String::from("version"), Value::U64(ver)),
                    ]),
                    audit_seq: seq,
                })
            }
            ("vfs", "write") => {
                let path = req
                    .arg("path")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let content = req
                    .arg("content")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let grant_id = match self.authorize_call("vfs", "write", path, ActionMask::WRITE) {
                    Ok(id) => id,
                    Err(err) => {
                        return Ok(CallResponse {
                            status: Err(err),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: self.audit.last_seq(),
                        });
                    }
                };
                let current_ver = self.files.get(path).map_or(0, |(_, v)| *v);
                if let Some(expected) = req.expected_version
                    && expected != current_ver
                {
                    return Ok(CallResponse {
                        status: Err(RBusError::Conflict),
                        new_version: Some(current_ver),
                        payload: Value::Map(vec![(
                            String::from("current_version"),
                            Value::U64(current_ver),
                        )]),
                        audit_seq: self.audit.last_seq(),
                    });
                }
                let next_ver = current_ver + 1;
                self.files
                    .insert(String::from(path), (String::from(content), next_ver));
                self.write_count += 1;
                let seq = self.audit.record(
                    self.tick,
                    self.subject(),
                    Some(grant_id),
                    "vfs",
                    "write",
                    path,
                    AuditOutcome::Allowed,
                    format!(
                        "binding={} domain={} principal={}",
                        caller.binding_kind.as_str(),
                        caller.execution_domain().as_str(),
                        caller.principal_label
                    ),
                );
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(next_ver),
                    payload: Value::Map(vec![(
                        String::from("bytes_written"),
                        Value::U64(content.len() as u64),
                    )]),
                    audit_seq: seq,
                })
            }
            ("jobs", "start") => {
                let target_service = req
                    .arg("target_service")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let target_action = req
                    .arg("target_action")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let resource = req
                    .arg("resource")
                    .and_then(Value::as_str)
                    .ok_or(RBusError::Invalid)?;
                let deadline_tick = req.arg("deadline_tick").and_then(Value::as_u64);
                let grant_id =
                    match self.authorize_call("jobs", "start", "service:jobs", ActionMask::READ) {
                        Ok(id) => id,
                        Err(err) => {
                            return Ok(CallResponse {
                                status: Err(err),
                                new_version: None,
                                payload: Value::Null,
                                audit_seq: self.audit.last_seq(),
                            });
                        }
                    };
                let job_id = self.next_job_id;
                self.next_job_id += 1;
                self.jobs.insert(
                    job_id,
                    JobRecord {
                        owner_pid: caller.subject_pid,
                        service: String::from(target_service),
                        action: String::from(target_action),
                        resource: String::from(resource),
                        state: JobState::Pending,
                        percent: 0,
                        phase: String::from("queued"),
                        message: String::from("job accepted"),
                        poll_count: 0,
                        deadline_tick,
                    },
                );
                let seq = self.audit.record(
                    self.tick,
                    self.subject(),
                    Some(grant_id),
                    "jobs",
                    "start",
                    resource,
                    AuditOutcome::Allowed,
                    format!("job_id={job_id} target={target_service}.{target_action}"),
                );
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("job_id"), Value::U64(job_id))]),
                    audit_seq: seq,
                })
            }
            ("jobs", "poll") => {
                let job_id = req
                    .arg("job_id")
                    .and_then(Value::as_u64)
                    .ok_or(RBusError::Invalid)?;
                let Some(job) = self.jobs.get_mut(&job_id) else {
                    return Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: self.audit.last_seq(),
                    });
                };
                if job.owner_pid != caller.subject_pid {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: self.audit.last_seq(),
                    });
                }
                if job.state != JobState::Cancelled {
                    if let Some(dl) = job.deadline_tick
                        && self.tick >= dl
                    {
                        job.state = JobState::DeadlineExceeded;
                        job.phase = String::from("timeout");
                        job.message = String::from("deadline exceeded");
                    } else {
                        job.poll_count = job.poll_count.saturating_add(1);
                        if job.poll_count == 1 {
                            job.state = JobState::Running;
                            job.percent = 45;
                            job.phase = String::from("reading");
                            job.message = format!(
                                "processing {}.{} on {}",
                                job.service, job.action, job.resource
                            );
                        } else {
                            job.state = JobState::Completed;
                            job.percent = 100;
                            job.phase = String::from("completed");
                            job.message = String::from("summary artifact ready");
                        }
                    }
                }
                let state_str = job.state.as_str();
                let payload = Value::Map(vec![
                    (String::from("state"), Value::Str(String::from(state_str))),
                    (String::from("percent"), Value::U64(u64::from(job.percent))),
                    (String::from("phase"), Value::Str(job.phase.clone())),
                    (String::from("message"), Value::Str(job.message.clone())),
                ]);
                let subject = self.subject();
                let seq = self.audit.record(
                    self.tick,
                    subject,
                    None,
                    "jobs",
                    "poll",
                    &req.resource,
                    AuditOutcome::Allowed,
                    format!("job_id={job_id} state={state_str}"),
                );
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: seq,
                })
            }
            ("jobs", "cancel") => {
                let job_id = req
                    .arg("job_id")
                    .and_then(Value::as_u64)
                    .ok_or(RBusError::Invalid)?;
                let Some(job) = self.jobs.get_mut(&job_id) else {
                    return Ok(CallResponse {
                        status: Err(RBusError::NotFound),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: self.audit.last_seq(),
                    });
                };
                if job.owner_pid != caller.subject_pid {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: self.audit.last_seq(),
                    });
                }
                job.state = JobState::Cancelled;
                job.phase = String::from("cancelled");
                job.message = String::from("cancelled by caller");
                let payload = Value::Map(vec![
                    (String::from("state"), Value::Str(String::from("cancelled"))),
                    (String::from("percent"), Value::U64(u64::from(job.percent))),
                    (String::from("phase"), Value::Str(job.phase.clone())),
                    (String::from("message"), Value::Str(job.message.clone())),
                ]);
                let subject = self.subject();
                let seq = self.audit.record(
                    self.tick,
                    subject,
                    None,
                    "jobs",
                    "cancel",
                    &req.resource,
                    AuditOutcome::Allowed,
                    format!("job_id={job_id} cancelled"),
                );
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: seq,
                })
            }
            ("pkg", "list") => {
                let seq = self.audit.record(
                    self.tick,
                    self.subject(),
                    None,
                    "pkg",
                    "list",
                    "service:pkg",
                    AuditOutcome::Allowed,
                    "listed",
                );
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::List(vec![Value::Str(String::from("notes@2.0.0"))]),
                    audit_seq: seq,
                })
            }
            _ => Ok(CallResponse {
                status: Err(RBusError::Unsupported),
                new_version: None,
                payload: Value::Null,
                audit_seq: self.audit.last_seq(),
            }),
        }
    }

    fn now_tick(&self) -> u64 {
        self.tick
    }

    fn server_api_version(&mut self) -> Result<(u16, u16), RBusError> {
        Ok((self.server_major, self.server_minor))
    }

    fn filter_grant(
        &mut self,
        caller: &CallerIdentity,
        service: &str,
        resource: &str,
        required: ActionMask,
    ) -> Result<bool, RBusError> {
        let scope = if resource.starts_with('/') {
            ResourceScope::workspace(resource)?
        } else if let Some(svc) = resource.strip_prefix("service:") {
            ResourceScope::service(svc)?
        } else {
            ResourceScope::service(service)?
        };
        Ok(matches!(
            self.authority.authorize(
                caller.subject_id(BOOT_GEN),
                &scope,
                required,
                self.tick,
                false
            ),
            Ok(_) | Err(RBusError::ConfirmationRequired)
        ))
    }

    fn set_caller_context(&mut self, caller: &CallerIdentity) {
        self.active_caller = Some(caller.clone());
    }
}

fn param(name: &str, kind: ParamType, required: bool) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(name),
    }
}

fn sample_summary_request(output_path: &str) -> WorkspaceSummaryRequest {
    WorkspaceSummaryRequest {
        mission_branch: String::from("/missions/notes-summary-1"),
        title: String::from("Weekly Notes Summary"),
        source_files: vec![
            String::from("/work/notes/standup.md"),
            String::from("/work/notes/roadmap.md"),
        ],
        output_path: String::from(output_path),
        deadline: None,
    }
}

#[test]
fn cross_binding_parity_byte_identical_summary_errors_cancellation_and_attribution() {
    let mut broker = MockPersonalBroker::new();
    let rust_pid = 41;
    let cli_pid = 42;
    let py_pid = 43;

    for pid in [rust_pid, cli_pid, py_pid] {
        broker.grant_workspace(
            pid,
            "/work/notes",
            ActionMask::READ,
            ConfirmationPolicy::None,
            Some(5000),
        );
        broker.grant_workspace(
            pid,
            "/missions/notes-summary-1",
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
            Some(5000),
        );
        broker.grant_service(
            pid,
            "jobs",
            ActionMask::READ | ActionMask::WRITE,
            Some(5000),
        );
    }

    let read_handle = ScopedHandle::new("/work/notes", ActionMask::READ, None).unwrap();
    let branch_handle = ScopedHandle::new(
        "/missions/notes-summary-1",
        ActionMask::WRITE | ActionMask::CREATE,
        Some(7),
    )
    .unwrap();

    // 1. Run identical tutorial workflow through RustNative, ShellCli, and HostPythonAdapter.
    let rust_caller = CallerIdentity::new(rust_pid, "notes-rust-app", BindingKind::RustNative);
    assert_eq!(rust_caller.execution_domain(), ExecutionDomain::NativeGuest);
    let rust_report = {
        let mut api = PersonalApi::new(&mut broker, rust_caller.clone()).unwrap();
        run_workspace_summary_workflow(
            &mut api,
            &read_handle,
            &branch_handle,
            &sample_summary_request("/missions/notes-summary-1/summary-rust.md"),
        )
        .unwrap()
    };

    let cli_caller = CallerIdentity::new(cli_pid, "shell-notes-cli", BindingKind::ShellCli);
    assert_eq!(cli_caller.execution_domain(), ExecutionDomain::NativeGuest);
    let cli_report = {
        let mut api = PersonalApi::new(&mut broker, cli_caller.clone()).unwrap();
        run_workspace_summary_workflow(
            &mut api,
            &read_handle,
            &branch_handle,
            &sample_summary_request("/missions/notes-summary-1/summary-cli.md"),
        )
        .unwrap()
    };

    let py_caller =
        CallerIdentity::new(py_pid, "host-python-script", BindingKind::HostPythonAdapter);
    assert_eq!(py_caller.execution_domain(), ExecutionDomain::HostAdapter);
    let py_report = {
        let mut api = PersonalApi::new(&mut broker, py_caller.clone()).unwrap();
        run_workspace_summary_workflow(
            &mut api,
            &read_handle,
            &branch_handle,
            &sample_summary_request("/missions/notes-summary-1/summary-py.md"),
        )
        .unwrap()
    };

    // Exact byte-identical summary output across all bindings.
    assert_eq!(
        rust_report.summary_markdown.as_bytes(),
        cli_report.summary_markdown.as_bytes()
    );
    assert_eq!(
        rust_report.summary_markdown.as_bytes(),
        py_report.summary_markdown.as_bytes()
    );
    assert_eq!(
        broker
            .files
            .get("/missions/notes-summary-1/summary-rust.md")
            .unwrap()
            .0
            .as_bytes(),
        broker
            .files
            .get("/missions/notes-summary-1/summary-cli.md")
            .unwrap()
            .0
            .as_bytes(),
    );

    // Verify canonical deterministic golden text (also matched by Python host client tests).
    let expected_golden = "\
# Weekly Notes Summary

- Schema: `rustic-personal-api-v1`
- Mission Branch: `/missions/notes-summary-1`
- Files Summarized: 2
- Total Bytes Read: 144
- Total Lines Read: 5

## Source Files

### 1. `/work/notes/roadmap.md`
- Bytes: 74
- Lines: 3
- Excerpt: # Q4 Architecture Roadmap

### 2. `/work/notes/standup.md`
- Bytes: 70
- Lines: 2
- Excerpt: Daily standup: verify cross-binding parity.
";
    assert_eq!(rust_report.summary_markdown, expected_golden);
    assert!(!rust_report.manual_equivalent.requires_ai);
    assert!(rust_report.manual_equivalent.steps.len() >= 4);

    // 2. Identical structured error codes across RustNative and ShellCli bindings.
    let rust_err = {
        let mut api = PersonalApi::new(&mut broker, rust_caller.clone()).unwrap();
        api.invoke_scoped(
            &read_handle,
            "vfs",
            "read",
            "/work/private/secrets.txt",
            TypedParamMap::new(),
            None,
            None,
        )
        .unwrap_err()
    };
    let cli_err = {
        let mut api = PersonalApi::new(&mut broker, cli_caller.clone()).unwrap();
        api.invoke_scoped(
            &read_handle,
            "vfs",
            "read",
            "/work/private/secrets.txt",
            TypedParamMap::new(),
            None,
            None,
        )
        .unwrap_err()
    };
    assert_eq!(rust_err.code(), RusticPersonalErrorCode::ScopeViolation);
    assert_eq!(rust_err.code(), cli_err.code());
    assert_eq!(rust_err.code_name(), cli_err.code_name());

    // 3. Identical cancellation semantics across RustNative and ShellCli bindings.
    for caller in [&rust_caller, &cli_caller] {
        let mut api = PersonalApi::new(&mut broker, caller.clone()).unwrap();
        let job = api
            .start_job(
                "vfs",
                "read",
                "/work/notes/roadmap.md",
                TypedParamMap::new(),
                Some(Deadline::at_tick(9000)),
            )
            .unwrap();
        let cancel_ev = api.cancel_job(&job).unwrap();
        assert_eq!(cancel_ev.state, JobState::Cancelled);
        let post_cancel = api.poll_progress(&job).unwrap_err();
        assert_eq!(post_cancel.code(), RusticPersonalErrorCode::Cancelled);
    }

    // 4. Verify accurate caller attribution in broker audit & call trace.
    assert_eq!(rust_report.caller, rust_caller);
    assert_eq!(cli_report.caller, cli_caller);
    assert_eq!(py_report.caller, py_caller);
    assert!(
        broker
            .attributed_calls
            .iter()
            .any(|(pid, label, kind, dom, _, _)| {
                *pid == rust_pid
                    && label == "notes-rust-app"
                    && kind == "rust_native"
                    && dom == "native_guest"
            })
    );
    assert!(
        broker
            .attributed_calls
            .iter()
            .any(|(pid, label, kind, dom, _, _)| {
                *pid == cli_pid
                    && label == "shell-notes-cli"
                    && kind == "shell_cli"
                    && dom == "native_guest"
            })
    );
    assert!(
        broker
            .attributed_calls
            .iter()
            .any(|(pid, label, kind, dom, _, _)| {
                *pid == py_pid
                    && label == "host-python-script"
                    && kind == "host_python_adapter"
                    && dom == "host_adapter"
            })
    );
}

#[test]
fn expired_or_revoked_grant_after_discovery_fails_closed_with_zero_writes() {
    let mut broker = MockPersonalBroker::new();
    let pid = 77;
    broker.grant_workspace(
        pid,
        "/work/notes",
        ActionMask::READ,
        ConfirmationPolicy::None,
        Some(150),
    );
    let write_grant = broker.grant_workspace(
        pid,
        "/missions/notes-summary-1",
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
        ConfirmationPolicy::None,
        Some(150),
    );

    let caller = CallerIdentity::new(pid, "expiring-client", BindingKind::RustNative);
    let read_handle = ScopedHandle::new("/work/notes", ActionMask::READ, None).unwrap();
    let branch_handle = ScopedHandle::new(
        "/missions/notes-summary-1",
        ActionMask::WRITE | ActionMask::CREATE,
        None,
    )
    .unwrap();

    // Discovery succeeds while grant is live, hides admin actions, and grants zero authority.
    {
        let mut api = PersonalApi::new(&mut broker, caller.clone()).unwrap();
        let discovered = api
            .discover_actions(&ResourceScope::workspace("/missions/notes-summary-1").unwrap())
            .unwrap();
        assert!(
            discovered
                .iter()
                .any(|d| d.service == "vfs" && d.action == "write")
        );
        assert!(!discovered.iter().any(|d| d.service == "sys"));
        assert!(
            !discovered
                .iter()
                .any(|d| d.service == "pkg" && d.action == "install")
        );
        assert!(discovered.iter().all(|d| !d.grants_authority));
    }

    // Advance clock past grant expiry AFTER discovery and handle creation!
    broker.tick = 151;
    let writes_before = broker.write_count;
    {
        let mut api = PersonalApi::new(&mut broker, caller.clone()).unwrap();
        let err = run_workspace_summary_workflow(
            &mut api,
            &read_handle,
            &branch_handle,
            &sample_summary_request("/missions/notes-summary-1/should-not-exist.md"),
        )
        .unwrap_err();
        assert_eq!(err.code(), RusticPersonalErrorCode::AccessExpired);
    }
    assert_eq!(broker.write_count, writes_before);
    assert!(
        !broker
            .files
            .contains_key("/missions/notes-summary-1/should-not-exist.md")
    );

    // Issue fresh read grant with long TTL, revoke write grant explicitly -> fails closed with 0 writes.
    broker.grant_workspace(
        pid,
        "/work/notes",
        ActionMask::READ,
        ConfirmationPolicy::None,
        Some(5000),
    );
    let write_grant_2 = broker.grant_workspace(
        pid,
        "/missions/notes-summary-1",
        ActionMask::WRITE | ActionMask::CREATE,
        ConfirmationPolicy::None,
        Some(5000),
    );
    broker
        .authority
        .revoke_grant(write_grant, broker.tick)
        .unwrap();
    broker
        .authority
        .revoke_grant(write_grant_2, broker.tick)
        .unwrap();

    {
        let mut api = PersonalApi::new(&mut broker, caller).unwrap();
        let err = run_workspace_summary_workflow(
            &mut api,
            &read_handle,
            &branch_handle,
            &sample_summary_request("/missions/notes-summary-1/revoked-write.md"),
        )
        .unwrap_err();
        assert_eq!(err.code(), RusticPersonalErrorCode::AccessRevoked);
    }
    assert_eq!(broker.write_count, writes_before);
    assert!(
        !broker
            .files
            .contains_key("/missions/notes-summary-1/revoked-write.md")
    );
}

#[test]
fn private_admin_surfaces_protected_approvals_and_unsupported_schemas_fail_closed() {
    let mut broker = MockPersonalBroker::new();
    let pid = 88;
    broker.grant_workspace(
        pid,
        "/missions/notes-summary-1",
        ActionMask::WRITE,
        ConfirmationPolicy::Required,
        Some(5000),
    );

    let caller = CallerIdentity::new(pid, "policy-probe", BindingKind::ShellCli);
    let mut api = PersonalApi::new(&mut broker, caller).unwrap();

    // Every raw administrative surface is refused with AdminSurfacePrivate + recovery hint.
    let admin_pairs = [
        ("sys", "power_off"),
        ("sys", "reboot"),
        ("pkg", "install"),
        ("pkg", "remove"),
        ("snap", "rollback"),
        ("audit", "clear"),
        ("agent", "session_open"),
        ("policy", "reload"),
        ("vfs", "vault_unlock"),
        ("ui", "screenshot"),
    ];
    for (service, action) in admin_pairs {
        assert!(!is_allowed_personal_action(service, action));
        let err = api
            .invoke(
                service,
                action,
                "service:admin",
                TypedParamMap::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(
            err.code(),
            RusticPersonalErrorCode::AdminSurfacePrivate,
            "{service}.{action} must be private"
        );
        assert!(!err.recovery_hint().is_empty());
    }

    // ADR-0007 protected approvals refused statically AND dynamically on confirmation-gated grants.
    let static_approval_err = api
        .invoke(
            "mission",
            "merge",
            "/missions/notes-summary-1",
            TypedParamMap::new(),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(
        static_approval_err.code(),
        RusticPersonalErrorCode::ApprovalRequired
    );

    let branch_handle =
        ScopedHandle::new("/missions/notes-summary-1", ActionMask::WRITE, None).unwrap();
    let mut write_params = TypedParamMap::new();
    write_params
        .insert_str("content", "needs human approval")
        .unwrap();
    let dynamic_approval_err = api
        .invoke_scoped(
            &branch_handle,
            "vfs",
            "write",
            "/missions/notes-summary-1/gated.md",
            write_params,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(
        dynamic_approval_err.code(),
        RusticPersonalErrorCode::ApprovalRequired
    );
    assert_eq!(api.bus().write_count, 0);

    // Unsupported service / action schema rejected with actionable hint.
    let unsupported = api
        .invoke(
            "experimental_ml",
            "unregistered_op",
            "service:experimental_ml",
            TypedParamMap::new(),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(
        unsupported.code(),
        RusticPersonalErrorCode::SchemaUnsupported
    );
    assert!(unsupported.recovery_hint().contains("discover_actions"));

    // Forbidden roots & privilege escalation rejected in ScopedHandle.
    assert_eq!(
        ScopedHandle::new("/vault", ActionMask::READ, None)
            .unwrap_err()
            .code(),
        RusticPersonalErrorCode::AdminSurfacePrivate
    );
    assert_eq!(
        ScopedHandle::new("/work/notes", ActionMask::ADMIN, None)
            .unwrap_err()
            .code(),
        RusticPersonalErrorCode::AdminSurfacePrivate
    );
    // Prefix-collision path escape rejected (`/work/notes` must not match `/work/notes2/x.md`).
    let notes_handle = ScopedHandle::new("/work/notes", ActionMask::READ, None).unwrap();
    assert_eq!(
        notes_handle
            .resolve_path("/work/notes2/leak.md")
            .unwrap_err()
            .code(),
        RusticPersonalErrorCode::ScopeViolation
    );
}

#[test]
fn live_service_minor_upgrade_succeeds_and_major_upgrade_fails_with_recovery_hint() {
    let mut broker = MockPersonalBroker::new();
    let pid = 91;
    broker.grant_workspace(
        pid,
        "/work/notes",
        ActionMask::READ,
        ConfirmationPolicy::None,
        Some(5000),
    );
    let caller = CallerIdentity::new(pid, "long-lived-client", BindingKind::RustNative);
    let handle = ScopedHandle::new("/work/notes", ActionMask::READ, None).unwrap();

    // Exact match 1.0 == 1.0.
    let exact = negotiate_version(1, 0, 1, 0).unwrap();
    assert_eq!(exact.compatibility, VersionCompatibility::ExactMatch);
    assert!(exact.warning.is_none());
    assert_eq!(exact.to_c_version().flags, RUSTIC_PERSONAL_VER_EXACT);

    // Live server minor upgrade 1.0 -> 1.2 while older 1.0 client stays connected.
    broker.server_minor = 2;
    {
        let mut api = PersonalApi::with_client_version(&mut broker, caller.clone(), 1, 0).unwrap();
        let res = api
            .invoke_scoped(
                &handle,
                "vfs",
                "read",
                "/work/notes/roadmap.md",
                TypedParamMap::new(),
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            res.negotiated.compatibility,
            VersionCompatibility::ServerMinorNewer
        );
        assert!(res.negotiated.warning.is_some());
        let c_ver: RusticPersonalVersion = res.negotiated.to_c_version();
        assert_eq!(c_ver.major, 1);
        assert_eq!(c_ver.minor, 0);
        assert_eq!(c_ver.flags, RUSTIC_PERSONAL_VER_SERVER_MINOR_NEWER);
    }

    // Live server breaking major upgrade 1.2 -> 2.0 -> fails closed with actionable hint.
    broker.server_major = 2;
    broker.server_minor = 0;
    {
        let mut api = PersonalApi::with_client_version(&mut broker, caller, 1, 0).unwrap();
        let err = api
            .invoke_scoped(
                &handle,
                "vfs",
                "read",
                "/work/notes/roadmap.md",
                TypedParamMap::new(),
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(err.code(), RusticPersonalErrorCode::VersionIncompatible);
        assert!(err.recovery_hint().contains("rustic-personal-api-v2"));
    }

    // Client asking for newer minor than server supports fails closed.
    let minor_too_new = negotiate_version(1, 3, 1, 0).unwrap_err();
    assert_eq!(
        minor_too_new.code(),
        RusticPersonalErrorCode::VersionIncompatible
    );
}

#[test]
fn async_jobs_progress_deadline_payload_ceiling_c_abi_and_facade_overhead() {
    let mut broker = MockPersonalBroker::new();
    let pid = 105;
    broker.grant_workspace(
        pid,
        "/work/notes",
        ActionMask::READ,
        ConfirmationPolicy::None,
        Some(50_000),
    );
    broker.grant_workspace(
        pid,
        "/missions/notes-summary-1",
        ActionMask::WRITE,
        ConfirmationPolicy::None,
        Some(50_000),
    );
    broker.grant_service(
        pid,
        "jobs",
        ActionMask::READ | ActionMask::WRITE,
        Some(50_000),
    );

    let caller = CallerIdentity::new(pid, "jobs-and-bench", BindingKind::CApi);
    assert_eq!(caller.execution_domain(), ExecutionDomain::NativeGuest);
    assert_eq!(PERSONAL_API_SCHEMA, "rustic-personal-api-v1");

    // 1. Async job progress -> completion + C ABI descriptor layout check.
    let mut api = PersonalApi::new(&mut broker, caller).unwrap();
    let job = api
        .start_job(
            "vfs",
            "read",
            "/work/notes/roadmap.md",
            TypedParamMap::new(),
            Some(Deadline::at_tick(5000)),
        )
        .unwrap();
    let ev1 = api.poll_progress(&job).unwrap();
    assert_eq!(ev1.state, JobState::Running);
    assert_eq!(ev1.percent, 45);
    assert_eq!(ev1.phase, "reading");

    let c_prog: RusticPersonalProgress = ev1.to_c_progress();
    assert_eq!(c_prog.job_id, job.job_id);
    assert_eq!(c_prog.state, RusticPersonalJobState::Running);
    assert_eq!(c_prog.percent, 45);
    assert_eq!(&c_prog.phase[..usize::from(c_prog.phase_len)], b"reading");

    let ev2 = api.poll_progress(&job).unwrap();
    assert_eq!(ev2.state, JobState::Completed);
    assert_eq!(ev2.percent, 100);

    // 2. Deadline expiration enforced before and during polling.
    let deadline_job = api
        .start_job(
            "vfs",
            "read",
            "/work/notes/standup.md",
            TypedParamMap::new(),
            Some(Deadline::at_tick(api.bus().now_tick() + 5)),
        )
        .unwrap();
    api.bus_mut().tick += 20;
    let dl_err = api.poll_progress(&deadline_job).unwrap_err();
    assert_eq!(dl_err.code(), RusticPersonalErrorCode::DeadlineExceeded);

    // 3. Payload > 16 KiB rejected before dispatching to transport.
    let branch_handle =
        ScopedHandle::new("/missions/notes-summary-1", ActionMask::WRITE, None).unwrap();
    let mut oversized = TypedParamMap::new();
    oversized
        .insert_str("content", "A".repeat(MAX_PERSONAL_PAYLOAD_BYTES + 64))
        .unwrap();
    let calls_before = api.bus().attributed_calls.len();
    let size_err = api
        .invoke_scoped(
            &branch_handle,
            "vfs",
            "write",
            "/missions/notes-summary-1/big.md",
            oversized,
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(size_err.code(), RusticPersonalErrorCode::PayloadTooLarge);
    assert_eq!(api.bus().attributed_calls.len(), calls_before);

    // 4. Deterministic facade overhead vs direct CallRequest SDK calls (+ wall-clock benchmark).
    let read_handle = ScopedHandle::new("/work/notes", ActionMask::READ, None).unwrap();
    let report =
        measure_facade_overhead(&mut api, &read_handle, "/work/notes/roadmap.md", 200).unwrap();
    assert_eq!(report.iterations, 200);
    assert_eq!(report.extra_wire_bytes_per_call, 0);
    assert_eq!(report.facade_encoded_bytes, report.direct_encoded_bytes);
    assert_eq!(report.validation_checks_per_call, 5);

    let bench_iters: u32 = 1_000;
    let t_facade = Instant::now();
    for _ in 0..bench_iters {
        let _ = api
            .invoke_scoped(
                &read_handle,
                "vfs",
                "read",
                "/work/notes/roadmap.md",
                TypedParamMap::new(),
                None,
                None,
            )
            .unwrap();
    }
    let facade_ns = t_facade.elapsed().as_nanos();

    let t_direct = Instant::now();
    for _ in 0..bench_iters {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from("/work/notes/roadmap.md"),
            args: vec![(
                String::from("path"),
                Value::Str(String::from("/work/notes/roadmap.md")),
            )],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = api.bus_mut().call_action(&req).unwrap();
        assert!(resp.status.is_ok());
    }
    let direct_ns = t_direct.elapsed().as_nanos();
    eprintln!(
        "[bench] iterations={bench_iters} facade_ns_per_call={} direct_ns_per_call={} wire_bytes_per_call={} extra_wire_bytes_per_call={}",
        facade_ns / u128::from(bench_iters),
        direct_ns / u128::from(bench_iters),
        report.facade_encoded_bytes / (report.iterations as usize),
        report.extra_wire_bytes_per_call
    );
    assert!(facade_ns < 5_000_000_000);
}
