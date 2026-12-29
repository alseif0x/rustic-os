// SPDX-License-Identifier: Apache-2.0
//! Transport abstraction ([`PersonalBus`]), guest `RBusClient` adapter, and [`PersonalApi`]
//! discovery, scoped invocation, and asynchronous job coordination.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, CallResponse, RBusError, ResourceScope, ServiceDesc, Value,
};

use super::policy::{
    enforce_surface_gate, estimate_payload_bytes, is_allowed_personal_action, validate_typed_params,
};
use super::types::{
    ActionInvocationResult, CallerIdentity, Deadline, DiscoveredAction, JobHandle, JobState,
    MAX_PERSONAL_PAYLOAD_BYTES, NegotiatedVersion, PERSONAL_API_ABI_MAJOR, PERSONAL_API_ABI_MINOR,
    PersonalApiError, ProgressEvent, ScopedHandle, TypedParamMap, negotiate_version,
};

/// Minimal transport interface decoupling [`PersonalApi`] from guest IPC so the same
/// facade runs over live Ring-3 [`crate::rbus::RBusClient`] and deterministic host tests.
pub trait PersonalBus {
    /// Lists registered `RBus` service names (read-only introspection).
    fn list_services(&mut self) -> Result<Vec<String>, RBusError>;

    /// Queries the typed [`ServiceDesc`] for `service`.
    fn describe_service(&mut self, service: &str) -> Result<ServiceDesc, RBusError>;

    /// Executes one live-authorized typed [`CallRequest`] against the broker.
    fn call_action(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;

    /// Returns the current monotonic bus tick for deadline enforcement.
    fn now_tick(&self) -> u64;

    /// Returns the server's advertised Personal API `(major, minor)` version.
    fn server_api_version(&mut self) -> Result<(u16, u16), RBusError> {
        Ok((PERSONAL_API_ABI_MAJOR, PERSONAL_API_ABI_MINOR))
    }

    /// Queries whether `caller` currently holds a live grant for `(service, resource, required)`
    /// so `discover_actions` hides ungranted actions without ever caching or granting authority.
    fn filter_grant(
        &mut self,
        _caller: &CallerIdentity,
        _service: &str,
        _resource: &str,
        _required: ActionMask,
    ) -> Result<bool, RBusError> {
        Ok(true)
    }

    /// Optional hook allowing transports/brokers to attribute subsequent calls to `caller`.
    fn set_caller_context(&mut self, _caller: &CallerIdentity) {}
}

impl<T: PersonalBus + ?Sized> PersonalBus for &mut T {
    fn list_services(&mut self) -> Result<Vec<String>, RBusError> {
        (**self).list_services()
    }

    fn describe_service(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
        (**self).describe_service(service)
    }

    fn call_action(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        (**self).call_action(req)
    }

    fn now_tick(&self) -> u64 {
        (**self).now_tick()
    }

    fn server_api_version(&mut self) -> Result<(u16, u16), RBusError> {
        (**self).server_api_version()
    }

    fn filter_grant(
        &mut self,
        caller: &CallerIdentity,
        service: &str,
        resource: &str,
        required: ActionMask,
    ) -> Result<bool, RBusError> {
        (**self).filter_grant(caller, service, resource, required)
    }

    fn set_caller_context(&mut self, caller: &CallerIdentity) {
        (**self).set_caller_context(caller);
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl PersonalBus for crate::rbus::RBusClient {
    fn list_services(&mut self) -> Result<Vec<String>, RBusError> {
        self.list()
    }

    fn describe_service(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
        self.describe(service)
    }

    fn call_action(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.call(req)
    }

    fn now_tick(&self) -> u64 {
        crate::runtime::clock()
    }
}

/// Stable user-space typed Personal API OS facade over `RBus`.
pub struct PersonalApi<B: PersonalBus> {
    bus: B,
    caller: CallerIdentity,
    client_major: u16,
    client_minor: u16,
    cancelled_jobs: Vec<u64>,
}

impl<B: PersonalBus> PersonalApi<B> {
    /// Creates a new [`PersonalApi`] facade targeting `PERSONAL_API_ABI_MAJOR.MINOR` (`1.0`).
    pub fn new(bus: B, caller: CallerIdentity) -> Result<Self, PersonalApiError> {
        Self::with_client_version(bus, caller, PERSONAL_API_ABI_MAJOR, PERSONAL_API_ABI_MINOR)
    }

    /// Creates a [`PersonalApi`] facade advertising an explicit client `(major, minor)` version.
    pub fn with_client_version(
        mut bus: B,
        caller: CallerIdentity,
        client_major: u16,
        client_minor: u16,
    ) -> Result<Self, PersonalApiError> {
        caller.validate()?;
        bus.set_caller_context(&caller);
        Ok(Self {
            bus,
            caller,
            client_major,
            client_minor,
            cancelled_jobs: Vec::new(),
        })
    }

    /// Returns the authenticated caller identity attached to this facade.
    pub fn caller(&self) -> &CallerIdentity {
        &self.caller
    }

    /// Returns a shared reference to the underlying [`PersonalBus`].
    pub fn bus(&self) -> &B {
        &self.bus
    }

    /// Returns a mutable reference to the underlying [`PersonalBus`].
    pub fn bus_mut(&mut self) -> &mut B {
        &mut self.bus
    }

    /// Negotiates protocol compatibility with the live server version.
    pub fn negotiate(&mut self) -> Result<NegotiatedVersion, PersonalApiError> {
        let (server_major, server_minor) = self
            .bus
            .server_api_version()
            .map_err(PersonalApiError::Transport)?;
        negotiate_version(
            self.client_major,
            self.client_minor,
            server_major,
            server_minor,
        )
    }

    /// Opens a path-confined [`ScopedHandle`] without conferring ambient authority.
    pub fn open_scoped_handle(
        &self,
        scope_root: &str,
        allowed_actions: ActionMask,
        mission_id: Option<u64>,
    ) -> Result<ScopedHandle, PersonalApiError> {
        ScopedHandle::new(scope_root, allowed_actions, mission_id)
    }

    /// Discovers public Personal API actions currently permitted for `self.caller` within `scope`.
    ///
    /// Discovery grants zero operational authority (`ADR-0002`); private administrative
    /// actions and actions requiring `ADMIN`/`ROLLBACK` are excluded deterministically.
    pub fn discover_actions(
        &mut self,
        scope: &ResourceScope,
    ) -> Result<Vec<DiscoveredAction>, PersonalApiError> {
        let _ = self.negotiate()?;
        self.bus.set_caller_context(&self.caller);

        let resource_str = match scope {
            ResourceScope::Workspace(path) => path.clone(),
            ResourceScope::Service(svc) => format!("service:{svc}"),
            ResourceScope::Process(pid) => format!("process:{pid}"),
            ResourceScope::Global => {
                return Err(PersonalApiError::AdminSurfacePrivate {
                    service: String::from("personal_api"),
                    action: String::from("discover_actions"),
                    hint: String::from(
                        "Global administrative discovery is private; pass a Workspace or Service scope.",
                    ),
                });
            }
        };

        let mut services = self
            .bus
            .list_services()
            .map_err(PersonalApiError::Transport)?;
        services.sort();

        let mut discovered = Vec::new();
        for svc_name in services {
            let desc = self
                .bus
                .describe_service(&svc_name)
                .map_err(PersonalApiError::Transport)?;
            for action in &desc.actions {
                if !is_allowed_personal_action(&desc.name, &action.name) {
                    continue;
                }
                if action.required_action.contains(ActionMask::ADMIN)
                    || action.required_action.contains(ActionMask::ROLLBACK)
                {
                    continue;
                }
                let allowed = self
                    .bus
                    .filter_grant(
                        &self.caller,
                        &desc.name,
                        &resource_str,
                        action.required_action,
                    )
                    .map_err(PersonalApiError::Transport)?;
                if allowed {
                    discovered.push(DiscoveredAction::from_desc(
                        &desc.name,
                        &desc.version,
                        action,
                    ));
                }
            }
        }
        discovered.sort_by(|a, b| a.service.cmp(&b.service).then(a.action.cmp(&b.action)));
        Ok(discovered)
    }

    /// Invokes a public Personal API action with live version negotiation, surface gating,
    /// schema validation, payload ceiling enforcement, and deadline checks.
    pub fn invoke(
        &mut self,
        service: &str,
        action: &str,
        resource: &str,
        params: TypedParamMap,
        expected_version: Option<u64>,
        deadline: Option<Deadline>,
    ) -> Result<ActionInvocationResult, PersonalApiError> {
        enforce_surface_gate(service, action, None)?;
        let negotiated = self.negotiate()?;
        self.check_deadline(deadline, None)?;

        let action_desc = self.lookup_action_desc(service, action)?;
        enforce_surface_gate(service, action, Some(action_desc.required_action))?;
        validate_typed_params(&action_desc, &params)?;

        let req = CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: String::from(resource),
            args: params.into_sorted_args(),
            expected_version,
            idempotency_key: None,
            confirmed: false,
        };
        let encoded_len = req.encode().map_err(PersonalApiError::Transport)?.len();
        if encoded_len > MAX_PERSONAL_PAYLOAD_BYTES {
            return Err(PersonalApiError::PayloadTooLarge {
                actual_bytes: encoded_len,
                max_bytes: MAX_PERSONAL_PAYLOAD_BYTES,
            });
        }

        self.bus.set_caller_context(&self.caller);
        let resp = self
            .bus
            .call_action(&req)
            .map_err(PersonalApiError::Transport)?;
        self.check_response(resp, service, action, resource, negotiated)
    }

    /// Invokes a filesystem/workspace action confined to `handle` with live authorization
    /// on every call (expired or revoked grants fail closed with zero writes).
    #[allow(clippy::too_many_arguments)]
    pub fn invoke_scoped(
        &mut self,
        handle: &ScopedHandle,
        service: &str,
        action: &str,
        target_path: &str,
        mut params: TypedParamMap,
        expected_version: Option<u64>,
        deadline: Option<Deadline>,
    ) -> Result<ActionInvocationResult, PersonalApiError> {
        enforce_surface_gate(service, action, None)?;
        let canonical_target = handle.resolve_path(target_path)?;
        let action_desc = self.lookup_action_desc(service, action)?;
        enforce_surface_gate(service, action, Some(action_desc.required_action))?;
        handle.permits(action_desc.required_action)?;

        if params.get("path").is_none() && action_desc.params.iter().any(|p| p.name == "path") {
            params.insert_str("path", canonical_target.clone())?;
        }
        if let Some(mid) = handle.mission_id()
            && params.get("mission_id").is_none()
            && action_desc.params.iter().any(|p| p.name == "mission_id")
        {
            params.insert_u64("mission_id", mid)?;
        }

        self.invoke(
            service,
            action,
            &canonical_target,
            params,
            expected_version,
            deadline,
        )
    }

    /// Starts an asynchronous Personal API job through `jobs.start` and returns a [`JobHandle`].
    pub fn start_job(
        &mut self,
        service: &str,
        action: &str,
        resource: &str,
        params: TypedParamMap,
        deadline: Option<Deadline>,
    ) -> Result<JobHandle, PersonalApiError> {
        enforce_surface_gate(service, action, None)?;
        let _ = self.negotiate()?;
        self.check_deadline(deadline, None)?;

        let payload_bytes = estimate_payload_bytes(&params);
        if payload_bytes > MAX_PERSONAL_PAYLOAD_BYTES {
            return Err(PersonalApiError::PayloadTooLarge {
                actual_bytes: payload_bytes,
                max_bytes: MAX_PERSONAL_PAYLOAD_BYTES,
            });
        }

        let mut args = params.into_sorted_args();
        args.push((
            String::from("target_service"),
            Value::Str(String::from(service)),
        ));
        args.push((
            String::from("target_action"),
            Value::Str(String::from(action)),
        ));
        args.push((String::from("resource"), Value::Str(String::from(resource))));
        if let Some(dl) = deadline {
            args.push((String::from("deadline_tick"), Value::U64(dl.expires_tick)));
        }

        let req = CallRequest {
            service: String::from("jobs"),
            action: String::from("start"),
            resource: String::from(resource),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let encoded_len = req.encode().map_err(PersonalApiError::Transport)?.len();
        if encoded_len > MAX_PERSONAL_PAYLOAD_BYTES {
            return Err(PersonalApiError::PayloadTooLarge {
                actual_bytes: encoded_len,
                max_bytes: MAX_PERSONAL_PAYLOAD_BYTES,
            });
        }

        self.bus.set_caller_context(&self.caller);
        let resp = self
            .bus
            .call_action(&req)
            .map_err(PersonalApiError::Transport)?;
        if let Err(err) = resp.status {
            return Err(PersonalApiError::from_rbus(err, "jobs", "start", resource));
        }

        let job_id = resp
            .payload
            .get("job_id")
            .and_then(Value::as_u64)
            .filter(|id| *id > 0)
            .ok_or_else(|| PersonalApiError::SchemaUnsupported {
                service: String::from("jobs"),
                action: String::from("start"),
                hint: String::from("jobs.start response did not include a valid non-zero job_id."),
            })?;

        Ok(JobHandle {
            job_id,
            service: String::from(service),
            action: String::from(action),
            resource: String::from(resource),
            deadline,
            owner_pid: self.caller.subject_pid,
        })
    }

    /// Polls progress for an active asynchronous job, enforcing caller ownership,
    /// cancellation state, and monotonic [`Deadline`] expiration.
    pub fn poll_progress(&mut self, handle: &JobHandle) -> Result<ProgressEvent, PersonalApiError> {
        let _ = self.negotiate()?;
        self.verify_job_owner(handle)?;
        if self.cancelled_jobs.contains(&handle.job_id) {
            return Err(PersonalApiError::Cancelled {
                job_id: handle.job_id,
            });
        }
        self.check_deadline(handle.deadline, Some(handle.job_id))?;

        let req = CallRequest {
            service: String::from("jobs"),
            action: String::from("poll"),
            resource: handle.resource.clone(),
            args: alloc::vec![(String::from("job_id"), Value::U64(handle.job_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        self.bus.set_caller_context(&self.caller);
        let resp = self
            .bus
            .call_action(&req)
            .map_err(PersonalApiError::Transport)?;
        if let Err(err) = resp.status {
            return Err(PersonalApiError::from_rbus(
                err,
                "jobs",
                "poll",
                &handle.resource,
            ));
        }

        let event = parse_progress_event(handle.job_id, resp.audit_seq, &resp.payload)?;
        match event.state {
            JobState::Cancelled => {
                self.record_cancelled(handle.job_id);
                Err(PersonalApiError::Cancelled {
                    job_id: handle.job_id,
                })
            }
            JobState::DeadlineExceeded => Err(PersonalApiError::DeadlineExceeded {
                job_id: Some(handle.job_id),
                deadline_tick: handle.deadline.map_or(0, |d| d.expires_tick),
                now_tick: self.bus.now_tick(),
            }),
            _ => Ok(event),
        }
    }

    /// Explicitly cancels an active asynchronous job and returns its final cancellation event.
    pub fn cancel_job(&mut self, handle: &JobHandle) -> Result<ProgressEvent, PersonalApiError> {
        let _ = self.negotiate()?;
        self.verify_job_owner(handle)?;

        let req = CallRequest {
            service: String::from("jobs"),
            action: String::from("cancel"),
            resource: handle.resource.clone(),
            args: alloc::vec![(String::from("job_id"), Value::U64(handle.job_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        self.bus.set_caller_context(&self.caller);
        let resp = self
            .bus
            .call_action(&req)
            .map_err(PersonalApiError::Transport)?;
        if let Err(err) = resp.status {
            return Err(PersonalApiError::from_rbus(
                err,
                "jobs",
                "cancel",
                &handle.resource,
            ));
        }

        self.record_cancelled(handle.job_id);
        let mut event = parse_progress_event(handle.job_id, resp.audit_seq, &resp.payload)?;
        event.state = JobState::Cancelled;
        Ok(event)
    }

    fn verify_job_owner(&self, handle: &JobHandle) -> Result<(), PersonalApiError> {
        if handle.owner_pid != self.caller.subject_pid {
            return Err(PersonalApiError::AccessDenied {
                resource: handle.resource.clone(),
                detail: String::from("JobHandle belongs to a different authenticated caller PID."),
            });
        }
        Ok(())
    }

    fn check_deadline(
        &self,
        deadline: Option<Deadline>,
        job_id: Option<u64>,
    ) -> Result<(), PersonalApiError> {
        if let Some(dl) = deadline {
            let now = self.bus.now_tick();
            if dl.is_expired(now) {
                return Err(PersonalApiError::DeadlineExceeded {
                    job_id,
                    deadline_tick: dl.expires_tick,
                    now_tick: now,
                });
            }
        }
        Ok(())
    }

    fn record_cancelled(&mut self, job_id: u64) {
        if !self.cancelled_jobs.contains(&job_id) {
            self.cancelled_jobs.push(job_id);
        }
    }

    fn lookup_action_desc(
        &mut self,
        service: &str,
        action: &str,
    ) -> Result<ActionDesc, PersonalApiError> {
        let svc_desc = match self.bus.describe_service(service) {
            Ok(desc) => desc,
            Err(RBusError::NotFound | RBusError::Unsupported) => {
                return Err(PersonalApiError::SchemaUnsupported {
                    service: String::from(service),
                    action: String::from(action),
                    hint: format!(
                        "Service '{service}' is not registered or exposes an unsupported schema."
                    ),
                });
            }
            Err(other) => return Err(PersonalApiError::Transport(other)),
        };

        svc_desc
            .actions
            .into_iter()
            .find(|a| a.name == action)
            .ok_or_else(|| PersonalApiError::SchemaUnsupported {
                service: String::from(service),
                action: String::from(action),
                hint: format!(
                    "Service '{service}' ({}) does not declare action '{action}'; re-run discover_actions.",
                    svc_desc.version
                ),
            })
    }

    fn check_response(
        &self,
        resp: CallResponse,
        service: &str,
        action: &str,
        resource: &str,
        negotiated: NegotiatedVersion,
    ) -> Result<ActionInvocationResult, PersonalApiError> {
        match resp.status {
            Ok(()) => Ok(ActionInvocationResult {
                payload: resp.payload,
                new_version: resp.new_version,
                audit_seq: resp.audit_seq,
                negotiated,
                caller: self.caller.clone(),
            }),
            Err(RBusError::Conflict) => Err(PersonalApiError::Conflict {
                resource: String::from(resource),
                current_version: resp
                    .new_version
                    .or_else(|| resp.payload.get("current_version").and_then(Value::as_u64)),
            }),
            Err(err) => Err(PersonalApiError::from_rbus(err, service, action, resource)),
        }
    }
}

fn parse_progress_event(
    job_id: u64,
    audit_seq: u64,
    payload: &Value,
) -> Result<ProgressEvent, PersonalApiError> {
    let state_label = payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("running");
    let state =
        JobState::from_label(state_label).ok_or_else(|| PersonalApiError::SchemaUnsupported {
            service: String::from("jobs"),
            action: String::from("poll"),
            hint: format!("Unrecognized job state '{state_label}' from server."),
        })?;
    let percent_raw = payload.get("percent").and_then(Value::as_u64).unwrap_or(0);
    let percent = u8::try_from(percent_raw.min(100)).unwrap_or(100);
    let phase = payload
        .get("phase")
        .and_then(Value::as_str)
        .unwrap_or("running")
        .to_string();
    let message = payload
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    Ok(ProgressEvent {
        job_id,
        state,
        percent,
        phase,
        message,
        audit_seq,
    })
}
