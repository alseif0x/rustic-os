// SPDX-License-Identifier: Apache-2.0
//! Dynamic Ring-3 `RBus` service registry, broker-enforced `ADR-0002` forwarding,
//! timeout sweeping, and disconnect/crash cleanup (`M112`).
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, AuditMeta, AuditOutcome, CallRequest, CallResponse, ForwardedCall,
    GrantId, RBusError, ResourceScope, ServiceDesc, SubjectId, Value, is_valid_service_name,
};

use crate::engine::{BrokerEngine, BrokerFs, CallerContext};

/// Maximum simultaneously registered Ring-3 dynamic services in `rbus-broker`.
pub const MAX_DYNAMIC_SERVICES: usize = 32;
/// Maximum in-flight forwarded calls queued across all dynamic services.
pub const MAX_PENDING_FORWARDS: usize = 64;
/// Default monotonic tick timeout for an in-flight dynamic service forward.
pub const DEFAULT_FORWARD_TIMEOUT_TICKS: u64 = 500;

/// IPC reply routing metadata for a client awaiting a forwarded dynamic-service call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredReplyTarget {
    pub client_endpoint_token: u64,
    pub ipc_correlation: u64,
    pub request_id: u64,
    pub out_offset: u64,
    pub out_capacity: u64,
}

/// Live dynamically registered Ring-3 service owned by an authenticated `RBus` subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicServiceEntry {
    pub owner: SubjectId,
    pub desc: ServiceDesc,
    pub registered_tick: u64,
}

/// Authorized call currently queued for or executing on a Ring-3 dynamic service provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingForward {
    pub forward_id: u64,
    pub correlation_id: u64,
    pub service: String,
    pub provider_owner: SubjectId,
    pub caller: CallerContext,
    pub grant_id: Option<GrantId>,
    pub resource_label: String,
    pub call_hash: Option<[u8; 32]>,
    pub idempotency_key: Option<u64>,
    pub request: CallRequest,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub dispatched: bool,
    pub caller_reply: Option<DeferredReplyTarget>,
}

/// Finalized forwarded call outcome waiting for IPC delivery to the original caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedForward {
    pub forward_id: u64,
    pub correlation_id: u64,
    pub caller_subject: SubjectId,
    pub target: Option<DeferredReplyTarget>,
    pub response: CallResponse,
}

/// Outcome of routing an `RBusOp::Call` request through [`BrokerEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallDispatch {
    /// Built-in static service, idempotent replay, or immediate refusal completed synchronously.
    Immediate(CallResponse),
    /// Authorized dynamic-service call enqueued for provider `PollForward` -> `CompleteForward`.
    Deferred {
        forward_id: u64,
        correlation_id: u64,
    },
}

/// Bounded registry of dynamically registered Ring-3 `RBus` services and in-flight forwards.
#[derive(Clone, Debug)]
pub struct DynamicServiceRegistry {
    services: Vec<DynamicServiceEntry>,
    pending: Vec<PendingForward>,
    completed: Vec<CompletedForward>,
    next_forward_id: u64,
    next_correlation_id: u64,
    forward_timeout_ticks: u64,
}

impl Default for DynamicServiceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicServiceRegistry {
    /// Creates an empty dynamic service registry with [`DEFAULT_FORWARD_TIMEOUT_TICKS`].
    pub const fn new() -> Self {
        Self {
            services: Vec::new(),
            pending: Vec::new(),
            completed: Vec::new(),
            next_forward_id: 1,
            next_correlation_id: 1,
            forward_timeout_ticks: DEFAULT_FORWARD_TIMEOUT_TICKS,
        }
    }

    /// Configures the monotonic tick timeout applied to newly forwarded calls.
    pub fn set_forward_timeout_ticks(&mut self, timeout_ticks: u64) {
        self.forward_timeout_ticks = timeout_ticks.max(1);
    }

    /// Returns the number of live dynamically registered services.
    pub fn len(&self) -> usize {
        self.services.len()
    }

    /// Returns `true` when no dynamic services are currently registered.
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }

    /// Returns the number of currently in-flight forwarded calls.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` when `name` is currently registered as a dynamic service.
    pub fn contains(&self, name: &str) -> bool {
        self.services.iter().any(|svc| svc.desc.name == name)
    }

    /// Returns the owning subject of dynamic service `name`, if registered.
    pub fn owner_of(&self, name: &str) -> Option<SubjectId> {
        self.services
            .iter()
            .find(|svc| svc.desc.name == name)
            .map(|svc| svc.owner)
    }

    /// Lists all live dynamic service names in registration order.
    pub fn list_names(&self) -> Vec<&str> {
        self.services
            .iter()
            .map(|svc| svc.desc.name.as_str())
            .collect()
    }

    /// Looks up the full [`ServiceDesc`] for dynamic service `name`.
    pub fn describe(&self, name: &str) -> Option<&ServiceDesc> {
        self.services
            .iter()
            .find(|svc| svc.desc.name == name)
            .map(|svc| &svc.desc)
    }

    /// Looks up `(provider_owner, &ActionDesc)` for a `(service, action)` pair.
    pub fn find_action(&self, service: &str, action: &str) -> Option<(SubjectId, &ActionDesc)> {
        let entry = self.services.iter().find(|svc| svc.desc.name == service)?;
        let act = entry.desc.actions.iter().find(|a| a.name == action)?;
        Some((entry.owner, act))
    }

    /// Registers or updates a dynamic service owned by `owner`.
    ///
    /// Rejects overwriting a service owned by another subject with [`RBusError::Conflict`]
    /// and enforces [`MAX_DYNAMIC_SERVICES`] with [`RBusError::Full`].
    pub fn register(
        &mut self,
        owner: SubjectId,
        desc: ServiceDesc,
        tick: u64,
    ) -> Result<(), RBusError> {
        if let Some(existing) = self.services.iter_mut().find(|s| s.desc.name == desc.name) {
            if existing.owner != owner {
                return Err(RBusError::Conflict);
            }
            existing.desc = desc;
            existing.registered_tick = tick;
            return Ok(());
        }
        if self.services.len() >= MAX_DYNAMIC_SERVICES {
            return Err(RBusError::Full);
        }
        self.services.push(DynamicServiceEntry {
            owner,
            desc,
            registered_tick: tick,
        });
        Ok(())
    }

    /// Unregisters a dynamic service by name and drains all of its in-flight forwards.
    pub fn unregister(&mut self, name: &str) -> Option<(DynamicServiceEntry, Vec<PendingForward>)> {
        let pos = self.services.iter().position(|s| s.desc.name == name)?;
        let removed = self.services.remove(pos);
        let cancelled = drain_matching(&mut self.pending, |fwd| fwd.service == name);
        Some((removed, cancelled))
    }

    /// Unregisters ALL dynamic services owned by `owner_subject` and drains all of their
    /// in-flight forwards so waiting callers are failed immediately instead of hanging.
    pub fn unregister_owner(
        &mut self,
        owner_subject: SubjectId,
    ) -> (Vec<String>, Vec<PendingForward>) {
        let mut removed_names = Vec::new();
        let mut idx = 0usize;
        while idx < self.services.len() {
            if self.services[idx].owner == owner_subject {
                removed_names.push(self.services.remove(idx).desc.name);
            } else {
                idx += 1;
            }
        }
        let cancelled =
            drain_matching(&mut self.pending, |fwd| fwd.provider_owner == owner_subject);
        (removed_names, cancelled)
    }

    /// Drops reply targets belonging to a disconnected caller endpoint so stale entries
    /// cannot linger in the completed queue.
    pub fn clear_caller_endpoint(&mut self, endpoint_token: u64) {
        self.completed.retain(|item| {
            item.target
                .is_none_or(|t| t.client_endpoint_token != endpoint_token)
        });
        for fwd in &mut self.pending {
            if fwd
                .caller_reply
                .is_some_and(|t| t.client_endpoint_token == endpoint_token)
            {
                fwd.caller_reply = None;
            }
        }
    }

    /// Drains all finalized forwarded responses ready for delivery to callers.
    pub fn take_completed(&mut self) -> Vec<CompletedForward> {
        core::mem::take(&mut self.completed)
    }

    fn alloc_forward_and_correlation(&mut self) -> (u64, u64) {
        let fid = self.next_forward_id;
        self.next_forward_id = self.next_forward_id.saturating_add(1).max(1);
        let cid = self.next_correlation_id;
        self.next_correlation_id = self.next_correlation_id.saturating_add(1).max(1);
        (fid, cid)
    }
}

fn drain_matching<T>(vec: &mut Vec<T>, mut pred: impl FnMut(&T) -> bool) -> Vec<T> {
    let mut matched = Vec::new();
    let mut idx = 0usize;
    while idx < vec.len() {
        if pred(&vec[idx]) {
            matched.push(vec.remove(idx));
        } else {
            idx += 1;
        }
    }
    matched
}

fn unavailable_response(detail: &str, audit_seq: u64) -> CallResponse {
    CallResponse {
        status: Err(RBusError::Unavailable),
        new_version: None,
        payload: Value::Map(vec![(
            String::from("error"),
            Value::Str(String::from(detail)),
        )]),
        audit_seq,
    }
}

fn dynamic_meta(correlation_id: u64, resource_class: &str, byte_count: u64) -> AuditMeta {
    AuditMeta {
        correlation_id,
        delegated_origin: None,
        resource_class: String::from(resource_class),
        byte_count,
        space_id: 0,
        dropped_since_last: 0,
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    #[allow(clippy::too_many_arguments)]
    fn audit_dynamic_service(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        action: &str,
        resource: &str,
        outcome: AuditOutcome,
        detail: &str,
    ) -> u64 {
        self.record_audit_with_meta(
            tick,
            subject,
            grant_id,
            "broker",
            action,
            resource,
            outcome,
            detail,
            dynamic_meta(0, "dynamic_service", 0),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn refuse_dynamic_call(
        &mut self,
        tick: u64,
        subject: SubjectId,
        grant_id: Option<GrantId>,
        req: &CallRequest,
        resource: &str,
        err: RBusError,
        detail: &str,
        include_error_payload: bool,
    ) -> CallDispatch {
        let audit_seq = self.record_audit_with_meta(
            tick,
            subject,
            grant_id,
            &req.service,
            &req.action,
            resource,
            AuditOutcome::from_error(err),
            detail,
            dynamic_meta(0, "dynamic_forward", 0),
        );
        let payload = if include_error_payload {
            Value::Map(vec![(
                String::from("error"),
                Value::Str(String::from(detail)),
            )])
        } else {
            Value::Null
        };
        CallDispatch::Immediate(CallResponse {
            status: Err(err),
            new_version: None,
            payload,
            audit_seq,
        })
    }

    /// Registers a Ring-3 dynamic service (`RBusOp::RegisterService`).
    ///
    /// Fail-closed `ADR-0002` enforcement:
    /// - Caller MUST be `caller.is_admin` OR hold an active `ActionMask::ADMIN` grant
    ///   covering `ResourceScope::Service(desc.name)`.
    /// - Rejects invalid descriptors, shadowing any built-in static service, or
    ///   overwriting a dynamic service owned by another subject (`RBusError::Conflict`).
    pub fn handle_register_service(
        &mut self,
        caller: CallerContext,
        desc: ServiceDesc,
        tick: u64,
    ) -> Result<u64, (RBusError, u64)> {
        self.last_tick = tick;
        self.sweep_expired_agent_sessions(tick);

        if desc.validate().is_err() {
            let seq = self.audit_dynamic_service(
                tick,
                caller.subject,
                None,
                "register_service",
                "service:<invalid>",
                AuditOutcome::Error,
                "invalid_service_desc",
            );
            return Err((RBusError::Invalid, seq));
        }

        let resource = format!("service:{}", desc.name);
        let grant_id = if caller.is_admin {
            None
        } else {
            if self.runs.active_run_for_pid(caller.subject.pid).is_some() {
                let seq = self.audit_dynamic_service(
                    tick,
                    caller.subject,
                    None,
                    "register_service",
                    &resource,
                    AuditOutcome::Denied,
                    "run_worker_sandbox_denied",
                );
                return Err((RBusError::Denied, seq));
            }
            if self.agent_sessions.is_subject_stopping(caller.subject) {
                let seq = self.audit_dynamic_service(
                    tick,
                    caller.subject,
                    None,
                    "register_service",
                    &resource,
                    AuditOutcome::Revoked,
                    "agent_session_stopping",
                );
                return Err((RBusError::Revoked, seq));
            }
            let scope = ResourceScope::Service(desc.name.clone());
            match self
                .authority
                .authorize(caller.subject, &scope, ActionMask::ADMIN, tick, false)
            {
                Ok(gid) => Some(gid),
                Err(err) => {
                    let seq = self.audit_dynamic_service(
                        tick,
                        caller.subject,
                        None,
                        "register_service",
                        &resource,
                        AuditOutcome::from_error(err),
                        "admin_grant_required",
                    );
                    return Err((err, seq));
                }
            }
        };

        if self.has_static_service(&desc.name) {
            let seq = self.audit_dynamic_service(
                tick,
                caller.subject,
                grant_id,
                "register_service",
                &resource,
                AuditOutcome::Conflict,
                "static_service_shadow_denied",
            );
            return Err((RBusError::Conflict, seq));
        }

        match self.dynamic_services.register(caller.subject, desc, tick) {
            Ok(()) => {
                let seq = self.audit_dynamic_service(
                    tick,
                    caller.subject,
                    grant_id,
                    "register_service",
                    &resource,
                    AuditOutcome::Allowed,
                    "registered",
                );
                Ok(seq)
            }
            Err(err) => {
                let detail = if err == RBusError::Conflict {
                    "service_owner_conflict"
                } else {
                    "dynamic_service_table_full"
                };
                let seq = self.audit_dynamic_service(
                    tick,
                    caller.subject,
                    grant_id,
                    "register_service",
                    &resource,
                    AuditOutcome::from_error(err),
                    detail,
                );
                Err((err, seq))
            }
        }
    }

    /// Unregisters a dynamic service (`RBusOp::UnregisterService`, owner or admin only),
    /// failing all in-flight [`PendingForward`]s for that service with [`RBusError::Unavailable`].
    pub fn handle_unregister_service(
        &mut self,
        caller: CallerContext,
        service_name: &str,
        tick: u64,
    ) -> Result<(u64, u64), (RBusError, u64)> {
        self.last_tick = tick;
        if !is_valid_service_name(service_name) {
            let seq = self.audit_dynamic_service(
                tick,
                caller.subject,
                None,
                "unregister_service",
                "service:<invalid>",
                AuditOutcome::Error,
                "invalid_service_name",
            );
            return Err((RBusError::Invalid, seq));
        }

        let resource = format!("service:{service_name}");
        let Some(owner) = self.dynamic_services.owner_of(service_name) else {
            let seq = self.audit_dynamic_service(
                tick,
                caller.subject,
                None,
                "unregister_service",
                &resource,
                AuditOutcome::Error,
                "service_not_found",
            );
            return Err((RBusError::NotFound, seq));
        };

        if !caller.is_admin && owner != caller.subject {
            let seq = self.audit_dynamic_service(
                tick,
                caller.subject,
                None,
                "unregister_service",
                &resource,
                AuditOutcome::Denied,
                "owner_or_admin_required",
            );
            return Err((RBusError::Denied, seq));
        }

        let cancelled = match self.dynamic_services.unregister(service_name) {
            Some((_, pending)) => {
                let count = pending.len() as u64;
                self.fail_pending_forwards(pending, "service_unregistered", tick);
                count
            }
            None => 0,
        };
        let detail = format!("cancelled={cancelled}");
        let seq = self.audit_dynamic_service(
            tick,
            caller.subject,
            None,
            "unregister_service",
            &resource,
            AuditOutcome::Allowed,
            &detail,
        );
        Ok((cancelled, seq))
    }

    /// Automatically unregisters all dynamic services owned by a disconnected or crashed
    /// client and fails every pending forward targeting them with [`RBusError::Unavailable`].
    pub fn unregister_dynamic_owner(&mut self, owner_subject: SubjectId, tick: u64) -> usize {
        let (removed_names, cancelled) = self.dynamic_services.unregister_owner(owner_subject);
        let removed_count = removed_names.len();
        self.fail_pending_forwards(cancelled, "provider_disconnected", tick);
        for name in removed_names {
            let resource = format!("service:{name}");
            let _ = self.audit_dynamic_service(
                tick,
                owner_subject,
                None,
                "unregister_service",
                &resource,
                AuditOutcome::Allowed,
                "owner_disconnected",
            );
        }
        removed_count
    }

    /// Evaluates `ADR-0002` authorization for a call targeting a dynamically registered
    /// service and enqueues a [`PendingForward`] if authorized.
    pub(crate) fn begin_dynamic_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
        reply_target: Option<DeferredReplyTarget>,
    ) -> CallDispatch {
        let Some((provider_owner, action_desc)) = self
            .dynamic_services
            .find_action(&req.service, &req.action)
            .map(|(owner, act)| (owner, act.clone()))
        else {
            return self.refuse_dynamic_call(
                tick,
                caller.subject,
                None,
                req,
                &req.resource,
                RBusError::NotFound,
                "unknown_service_or_action",
                false,
            );
        };

        let resource_label = format!("service:{}", req.service);
        let required_action = action_desc.required_action;
        if required_action.is_empty() {
            return self.refuse_dynamic_call(
                tick,
                caller.subject,
                None,
                req,
                &resource_label,
                RBusError::Denied,
                "empty_required_action",
                false,
            );
        }

        let grant_id = if caller.is_admin {
            None
        } else {
            if self.runs.active_run_for_pid(caller.subject.pid).is_some() {
                return self.refuse_dynamic_call(
                    tick,
                    caller.subject,
                    None,
                    req,
                    &resource_label,
                    RBusError::Denied,
                    "run_worker_sandbox_denied",
                    true,
                );
            }
            if self.agent_sessions.is_subject_stopping(caller.subject) {
                return self.refuse_dynamic_call(
                    tick,
                    caller.subject,
                    None,
                    req,
                    &resource_label,
                    RBusError::Revoked,
                    "agent_session_stopping",
                    true,
                );
            }
            let scope = ResourceScope::Service(req.service.clone());
            match self
                .authority
                .authorize(caller.subject, &scope, required_action, tick, false)
            {
                Ok(gid) => Some(gid),
                Err(err) => {
                    return self.refuse_dynamic_call(
                        tick,
                        caller.subject,
                        None,
                        req,
                        &resource_label,
                        err,
                        err.as_str(),
                        false,
                    );
                }
            }
        };

        let call_hash = req
            .idempotency_key
            .and_then(|_| crate::approval_exec::canonical_call_hash(req));
        if let Some((key, hash)) = req.idempotency_key.zip(call_hash)
            && let Some(cached) = self.lookup_idempotency(caller.subject, key, hash)
        {
            let _ = self.record_audit_with_meta(
                tick,
                caller.subject,
                grant_id,
                &req.service,
                &req.action,
                &resource_label,
                AuditOutcome::Allowed,
                "idempotent_replay",
                dynamic_meta(0, "dynamic_forward", 0),
            );
            return CallDispatch::Immediate(cached);
        }

        if self.dynamic_services.pending.len() >= MAX_PENDING_FORWARDS {
            return self.refuse_dynamic_call(
                tick,
                caller.subject,
                grant_id,
                req,
                &resource_label,
                RBusError::Full,
                "forward_queue_full",
                true,
            );
        }

        let (forward_id, correlation_id) = self.dynamic_services.alloc_forward_and_correlation();
        let deadline_tick = tick.saturating_add(self.dynamic_services.forward_timeout_ticks);
        self.dynamic_services.pending.push(PendingForward {
            forward_id,
            correlation_id,
            service: req.service.clone(),
            provider_owner,
            caller,
            grant_id,
            resource_label,
            call_hash,
            idempotency_key: req.idempotency_key,
            request: req.clone(),
            created_tick: tick,
            deadline_tick,
            dispatched: false,
            caller_reply: reply_target,
        });

        CallDispatch::Deferred {
            forward_id,
            correlation_id,
        }
    }

    /// Non-blocking dequeue of the next authorized [`ForwardedCall`] owned by `caller`
    /// (`RBusOp::PollForward`).
    ///
    /// Returns `Ok(None)` when no undispatched work is queued for `caller`.
    pub fn handle_poll_forward(
        &mut self,
        caller: CallerContext,
        now_tick: u64,
        out_capacity: u64,
    ) -> Result<Option<(u64, Vec<u8>)>, RBusError> {
        self.last_tick = now_tick;
        self.sweep_expired_forwards(now_tick);

        let Some(pos) = self
            .dynamic_services
            .pending
            .iter()
            .position(|fwd| !fwd.dispatched && fwd.provider_owner == caller.subject)
        else {
            return Ok(None);
        };

        let fwd = &self.dynamic_services.pending[pos];
        let envelope = ForwardedCall {
            forward_id: fwd.forward_id,
            correlation_id: fwd.correlation_id,
            caller_subject: fwd.caller.subject,
            caller_is_admin: fwd.caller.is_admin,
            tick: fwd.created_tick,
            request: fwd.request.clone(),
        };
        let encoded = envelope.encode()?;
        if (encoded.len() as u64) > out_capacity {
            return Err(RBusError::TooLarge);
        }

        let forward_id = fwd.forward_id;
        self.dynamic_services.pending[pos].dispatched = true;
        Ok(Some((forward_id, encoded)))
    }

    /// Finalizes a forwarded dynamic-service call (`RBusOp::CompleteForward`), recording
    /// `AuditEntry v2` with the broker-assigned `correlation_id` and enqueueing the caller reply.
    pub fn handle_complete_forward(
        &mut self,
        caller: CallerContext,
        forward_id: u64,
        mut resp: CallResponse,
        byte_count: u64,
        now_tick: u64,
    ) -> Result<u64, RBusError> {
        self.last_tick = now_tick;
        if forward_id == 0 {
            return Err(RBusError::Invalid);
        }

        let Some(pos) = self
            .dynamic_services
            .pending
            .iter()
            .position(|fwd| fwd.forward_id == forward_id)
        else {
            return Err(RBusError::NotFound);
        };

        if self.dynamic_services.pending[pos].provider_owner != caller.subject {
            return Err(RBusError::Denied);
        }

        let fwd = self.dynamic_services.pending.remove(pos);
        let (outcome, detail) = match resp.status {
            Ok(()) => (AuditOutcome::Allowed, "forwarded_ok"),
            Err(err) => (AuditOutcome::from_error(err), err.as_str()),
        };
        let audit_seq = self.record_audit_with_meta(
            now_tick,
            fwd.caller.subject,
            fwd.grant_id,
            &fwd.request.service,
            &fwd.request.action,
            &fwd.resource_label,
            outcome,
            detail,
            dynamic_meta(fwd.correlation_id, "dynamic_forward", byte_count),
        );
        resp.audit_seq = audit_seq;

        if resp.status.is_ok()
            && let Some((key, hash)) = fwd.idempotency_key.zip(fwd.call_hash)
        {
            self.store_idempotency(fwd.caller.subject, key, hash, resp.clone());
        }

        self.dynamic_services.completed.push(CompletedForward {
            forward_id: fwd.forward_id,
            correlation_id: fwd.correlation_id,
            caller_subject: fwd.caller.subject,
            target: fwd.caller_reply,
            response: resp,
        });
        Ok(audit_seq)
    }

    /// Sweeps expired in-flight forwards whose deadline has elapsed at `now_tick`,
    /// failing each waiting caller cleanly with [`RBusError::Unavailable`].
    pub fn sweep_expired_forwards(&mut self, now_tick: u64) -> usize {
        let expired = drain_matching(&mut self.dynamic_services.pending, |fwd| {
            now_tick >= fwd.deadline_tick
        });
        let count = expired.len();
        self.fail_pending_forwards(expired, "forward_timeout", now_tick);
        count
    }

    /// Drains all finalized forwarded responses ready for IPC delivery to callers.
    pub fn take_completed_forwards(&mut self) -> Vec<CompletedForward> {
        self.dynamic_services.take_completed()
    }

    fn fail_pending_forwards(
        &mut self,
        pending: Vec<PendingForward>,
        reason: &'static str,
        tick: u64,
    ) {
        for fwd in pending {
            let audit_seq = self.record_audit_with_meta(
                tick,
                fwd.caller.subject,
                fwd.grant_id,
                &fwd.request.service,
                &fwd.request.action,
                &fwd.resource_label,
                AuditOutcome::Error,
                reason,
                dynamic_meta(fwd.correlation_id, "dynamic_forward", 0),
            );
            self.dynamic_services.completed.push(CompletedForward {
                forward_id: fwd.forward_id,
                correlation_id: fwd.correlation_id,
                caller_subject: fwd.caller.subject,
                target: fwd.caller_reply,
                response: unavailable_response(reason, audit_seq),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use crate::server::{DispatchReply, dispatch_request, dispatch_request_step};
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ParamDesc, ParamType, RBusRequest,
        RBusRequestPayload, decode_service_list,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 1),
        is_admin: true,
    };
    const PROVIDER: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 20),
        is_admin: false,
    };
    const OTHER_PROVIDER: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 21),
        is_admin: false,
    };
    const CLIENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 30),
        is_admin: false,
    };

    fn sample_service(name: &str) -> ServiceDesc {
        ServiceDesc {
            name: String::from(name),
            version: String::from("1.0.0"),
            description: String::from("Dynamic Ring-3 test service"),
            actions: vec![
                ActionDesc {
                    name: String::from("get"),
                    description: String::from("Read key"),
                    required_action: ActionMask::READ,
                    params: vec![ParamDesc {
                        name: String::from("key"),
                        kind: ParamType::Str,
                        required: true,
                        description: String::from("Key name"),
                    }],
                },
                ActionDesc {
                    name: String::from("set"),
                    description: String::from("Write key"),
                    required_action: ActionMask::WRITE,
                    params: vec![ParamDesc {
                        name: String::from("key"),
                        kind: ParamType::Str,
                        required: true,
                        description: String::from("Key name"),
                    }],
                },
            ],
        }
    }

    fn issue_service_grant(
        engine: &mut BrokerEngine<MockFs>,
        subject: SubjectId,
        service: &str,
        actions: ActionMask,
        tick: u64,
    ) {
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject,
                    scope: ResourceScope::Service(String::from(service)),
                    actions,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(50_000),
                    snapshot_name: None,
                },
                tick,
            )
            .unwrap();
    }

    fn kv_call(service: &str, action: &str, key: &str) -> CallRequest {
        CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: format!("service:{service}"),
            args: vec![(String::from("key"), Value::Str(String::from(key)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn wire_req(id: u64, payload: RBusRequestPayload) -> RBusRequest {
        RBusRequest {
            request_id: id,
            payload,
        }
    }

    fn call_op(req_len: usize) -> RBusRequestPayload {
        RBusRequestPayload::Call {
            req_offset: 0,
            req_len: req_len as u64,
            out_offset: 32_768,
            out_capacity: 32_768,
            tick: 1,
        }
    }

    #[test]
    fn register_enforces_adr0002_auth_validation_static_shadow_and_owner_conflict() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let reg_err = |eng: &mut BrokerEngine<MockFs>, c, desc, t| {
            eng.handle_register_service(c, desc, t).unwrap_err().0
        };

        assert_eq!(
            reg_err(&mut engine, ADMIN, sample_service(""), 1),
            RBusError::Invalid
        );
        assert_eq!(
            reg_err(&mut engine, ADMIN, sample_service("bad/name"), 2),
            RBusError::Invalid
        );
        let mut empty_mask = sample_service("kv");
        empty_mask.actions[0].required_action = ActionMask::NONE;
        assert_eq!(
            reg_err(&mut engine, ADMIN, empty_mask, 3),
            RBusError::Invalid
        );

        // Non-admin without ADMIN grant on service:kv is denied fail-closed.
        assert_eq!(
            reg_err(&mut engine, PROVIDER, sample_service("kv"), 4),
            RBusError::Denied
        );
        issue_service_grant(
            &mut engine,
            PROVIDER.subject,
            "kv",
            ActionMask::READ | ActionMask::WRITE,
            5,
        );
        assert_eq!(
            reg_err(&mut engine, PROVIDER, sample_service("kv"), 6),
            RBusError::Denied
        );

        // Static built-in service shadowing is strictly rejected even for ADMIN!
        assert!(engine.has_static_service("vfs"));
        assert!(engine.has_static_service("broker"));
        assert_eq!(
            reg_err(&mut engine, ADMIN, sample_service("vfs"), 7),
            RBusError::Conflict
        );
        assert_eq!(
            reg_err(&mut engine, ADMIN, sample_service("broker"), 8),
            RBusError::Conflict
        );

        // With ActionMask::ADMIN on service:kv, PROVIDER succeeds!
        issue_service_grant(&mut engine, PROVIDER.subject, "kv", ActionMask::ADMIN, 9);
        assert!(
            engine
                .handle_register_service(PROVIDER, sample_service("kv"), 10)
                .is_ok()
        );

        // Another subject (even ADMIN) cannot overwrite PROVIDER's live service.
        issue_service_grant(
            &mut engine,
            OTHER_PROVIDER.subject,
            "kv",
            ActionMask::ADMIN,
            11,
        );
        assert_eq!(
            reg_err(&mut engine, OTHER_PROVIDER, sample_service("kv"), 12),
            RBusError::Conflict
        );
        assert_eq!(
            reg_err(&mut engine, ADMIN, sample_service("kv"), 13),
            RBusError::Conflict
        );

        // List & Describe transparently expose live dynamic services.
        let (list_bytes, count) = engine.handle_list().unwrap();
        let names = decode_service_list(&list_bytes).unwrap();
        assert_eq!(count as usize, names.len());
        assert!(names.iter().any(|n| n == "kv"));
        let desc_bytes = engine.handle_describe("kv").unwrap();
        assert_eq!(ServiceDesc::decode(&desc_bytes).unwrap().name, "kv");

        // Non-owner cannot unregister PROVIDER's service; owner can.
        assert_eq!(
            engine
                .handle_unregister_service(OTHER_PROVIDER, "kv", 14)
                .unwrap_err()
                .0,
            RBusError::Denied
        );
        assert_eq!(
            engine
                .handle_unregister_service(PROVIDER, "kv", 15)
                .unwrap()
                .0,
            0
        );
        assert_eq!(engine.handle_describe("kv"), Err(RBusError::NotFound));
    }

    #[test]
    fn forwarding_enforces_caller_grants_records_correlation_audit_and_handles_wire_dispatch() {
        let mut engine = BrokerEngine::new(MockFs::new());
        let mut vmo = vec![0u8; 65_536];
        let poll_op = RBusRequestPayload::PollForward {
            out_offset: 0,
            out_capacity: 32_768,
        };

        issue_service_grant(&mut engine, PROVIDER.subject, "kv", ActionMask::ADMIN, 1);
        let desc_bytes = sample_service("kv").encode().unwrap();
        vmo[..desc_bytes.len()].copy_from_slice(&desc_bytes);
        let reg_reply = dispatch_request(
            &mut engine,
            PROVIDER,
            wire_req(
                1,
                RBusRequestPayload::RegisterService {
                    desc_offset: 0,
                    desc_len: desc_bytes.len() as u64,
                },
            ),
            10,
            Some(&mut vmo),
        );
        assert_eq!(reg_reply.status, Ok(()));

        // Caller without READ grant on service:kv is denied BEFORE forwarding.
        let call_bytes = kv_call("kv", "get", "alpha").encode().unwrap();
        vmo[..call_bytes.len()].copy_from_slice(&call_bytes);
        let DispatchReply::Ready(denied_reply) = dispatch_request_step(
            &mut engine,
            CLIENT,
            wire_req(2, call_op(call_bytes.len())),
            11,
            Some(&mut vmo),
            None,
        ) else {
            panic!("unauthorized call must refuse immediately");
        };
        assert_eq!(denied_reply.status, Ok(()));
        let denied_resp =
            CallResponse::decode(&vmo[32_768..32_768 + denied_reply.bytes_written as usize])
                .unwrap();
        assert_eq!(denied_resp.status, Err(RBusError::Denied));
        assert_eq!(engine.dynamic_services().pending_len(), 0);

        // Empty PollForward returns Ok with has_item == 0.
        let empty_poll = dispatch_request(
            &mut engine,
            PROVIDER,
            wire_req(3, poll_op),
            12,
            Some(&mut vmo),
        );
        assert_eq!(
            (
                empty_poll.status,
                empty_poll.value1,
                empty_poll.bytes_written
            ),
            (Ok(()), 0, 0)
        );

        // Grant READ (only) to CLIENT -> `set` denied, `get` forwards!
        issue_service_grant(&mut engine, CLIENT.subject, "kv", ActionMask::READ, 13);
        let write_bytes = kv_call("kv", "set", "alpha").encode().unwrap();
        vmo[..write_bytes.len()].copy_from_slice(&write_bytes);
        assert!(matches!(
            dispatch_request_step(
                &mut engine,
                CLIENT,
                wire_req(4, call_op(write_bytes.len())),
                14,
                Some(&mut vmo),
                None,
            ),
            DispatchReply::Ready(_)
        ));

        // Authorized `kv.get` -> returns Deferred!
        vmo[..call_bytes.len()].copy_from_slice(&call_bytes);
        let target = DeferredReplyTarget {
            client_endpoint_token: 99,
            ipc_correlation: 5,
            request_id: 5,
            out_offset: 32_768,
            out_capacity: 32_768,
        };
        let DispatchReply::Deferred {
            forward_id,
            correlation_id,
        } = dispatch_request_step(
            &mut engine,
            CLIENT,
            wire_req(5, call_op(call_bytes.len())),
            15,
            Some(&mut vmo),
            Some(target),
        )
        else {
            panic!("expected deferred forward");
        };
        assert_eq!((forward_id, correlation_id), (1, 1));

        // Another client cannot poll PROVIDER's forward queue; PROVIDER receives exact envelope.
        assert_eq!(
            dispatch_request(
                &mut engine,
                OTHER_PROVIDER,
                wire_req(6, poll_op),
                16,
                Some(&mut vmo)
            )
            .value1,
            0
        );
        let poll = dispatch_request(
            &mut engine,
            PROVIDER,
            wire_req(7, poll_op),
            17,
            Some(&mut vmo),
        );
        assert_eq!(
            (poll.status, poll.value0, poll.value1),
            (Ok(()), forward_id, 1)
        );
        let env = ForwardedCall::decode(&vmo[..poll.bytes_written as usize]).unwrap();
        assert_eq!(
            (
                env.forward_id,
                env.correlation_id,
                env.caller_subject,
                env.caller_is_admin
            ),
            (forward_id, correlation_id, CLIENT.subject, false)
        );
        assert_eq!(env.request.action, "get");

        // Spoofed CompleteForward from another subject is denied; authentic one completes + audits!
        let resp_bytes = CallResponse {
            status: Ok(()),
            new_version: Some(7),
            payload: Value::Str(String::from("value-42")),
            audit_seq: 9999,
        }
        .encode()
        .unwrap();
        vmo[..resp_bytes.len()].copy_from_slice(&resp_bytes);
        let complete_op = RBusRequestPayload::CompleteForward {
            forward_id,
            resp_offset: 0,
            resp_len: resp_bytes.len() as u64,
        };
        assert_eq!(
            dispatch_request(
                &mut engine,
                OTHER_PROVIDER,
                wire_req(8, complete_op),
                18,
                Some(&mut vmo)
            )
            .status,
            Err(RBusError::Denied)
        );
        let done = dispatch_request(
            &mut engine,
            PROVIDER,
            wire_req(9, complete_op),
            19,
            Some(&mut vmo),
        );
        assert_eq!(done.status, Ok(()));
        assert!(done.audit_seq > 0);

        let completed = engine.take_completed_forwards();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].target, Some(target));
        assert_eq!(completed[0].response.status, Ok(()));
        assert_eq!(completed[0].response.audit_seq, done.audit_seq);
        assert_eq!(
            completed[0].response.payload,
            Value::Str(String::from("value-42"))
        );

        let last_audit = engine.audit_log().entries().last().unwrap();
        assert_eq!(last_audit.correlation_id, correlation_id);
        assert_eq!(last_audit.resource_class, "dynamic_forward");
        assert_eq!(last_audit.byte_count, resp_bytes.len() as u64);
        assert_eq!(last_audit.outcome, AuditOutcome::Allowed);

        let Ok((_, verify_payload, _)) = engine.exec_audit_verify() else {
            panic!("audit.verify failed");
        };
        assert_eq!(verify_payload.get("ok"), Some(&Value::Bool(true)));
    }

    #[test]
    fn disconnect_unregister_and_timeout_fail_pending_callers_with_unavailable() {
        let mut engine = BrokerEngine::new(MockFs::new());
        issue_service_grant(&mut engine, PROVIDER.subject, "svc_a", ActionMask::ADMIN, 1);
        issue_service_grant(&mut engine, PROVIDER.subject, "svc_b", ActionMask::ADMIN, 2);
        issue_service_grant(&mut engine, CLIENT.subject, "svc_a", ActionMask::READ, 3);
        issue_service_grant(&mut engine, CLIENT.subject, "svc_b", ActionMask::READ, 4);

        engine
            .handle_register_service(PROVIDER, sample_service("svc_a"), 10)
            .unwrap();
        engine
            .handle_register_service(PROVIDER, sample_service("svc_b"), 11)
            .unwrap();

        // 1) Explicit UnregisterService fails in-flight forwards for svc_a with Unavailable.
        assert!(matches!(
            engine.begin_dynamic_call(CLIENT, &kv_call("svc_a", "get", "k1"), 20, None),
            CallDispatch::Deferred { .. }
        ));
        let (cancelled, _) = engine
            .handle_unregister_service(PROVIDER, "svc_a", 21)
            .unwrap();
        assert_eq!(cancelled, 1);
        let done_unreg = engine.take_completed_forwards();
        assert_eq!(done_unreg.len(), 1);
        assert_eq!(done_unreg[0].response.status, Err(RBusError::Unavailable));

        // 2) Provider disconnect automatically unregisters svc_b and fails pending callers!
        assert!(matches!(
            engine.begin_dynamic_call(CLIENT, &kv_call("svc_b", "get", "k2"), 30, None),
            CallDispatch::Deferred { .. }
        ));
        engine.client_disconnected(PROVIDER.subject);
        assert!(!engine.dynamic_services().contains("svc_b"));
        let done_disc = engine.take_completed_forwards();
        assert_eq!(done_disc.len(), 1);
        assert_eq!(done_disc[0].response.status, Err(RBusError::Unavailable));

        // 3) Timeout sweep fails stalled forwards after DEFAULT_FORWARD_TIMEOUT_TICKS.
        // Provider's prior grants were revoked on disconnect; re-grant a fresh connection.
        issue_service_grant(
            &mut engine,
            PROVIDER.subject,
            "svc_b",
            ActionMask::ADMIN,
            99,
        );
        engine
            .handle_register_service(PROVIDER, sample_service("svc_b"), 100)
            .unwrap();
        assert!(matches!(
            engine.begin_dynamic_call(CLIENT, &kv_call("svc_b", "get", "k3"), 100, None),
            CallDispatch::Deferred { .. }
        ));
        assert_eq!(
            engine.sweep_expired_forwards(100 + DEFAULT_FORWARD_TIMEOUT_TICKS - 1),
            0
        );
        assert_eq!(
            engine.sweep_expired_forwards(100 + DEFAULT_FORWARD_TIMEOUT_TICKS),
            1
        );
        let done_timeout = engine.take_completed_forwards();
        assert_eq!(done_timeout.len(), 1);
        assert_eq!(done_timeout[0].response.status, Err(RBusError::Unavailable));
    }

    #[test]
    fn dynamic_bounds_same_owner_update_admin_unregister_revocation_and_idempotency() {
        let mut engine = BrokerEngine::new(MockFs::new());
        for idx in 0..MAX_DYNAMIC_SERVICES {
            let name = format!("dyn{idx}");
            engine
                .handle_register_service(ADMIN, sample_service(&name), 10 + idx as u64)
                .unwrap();
        }
        assert_eq!(
            engine
                .handle_register_service(ADMIN, sample_service("dyn_overflow"), 100)
                .unwrap_err()
                .0,
            RBusError::Full
        );
        // Same owner updating an existing service succeeds even at capacity.
        let mut updated = sample_service("dyn0");
        updated.version = String::from("2.0.0");
        assert!(engine.handle_register_service(ADMIN, updated, 101).is_ok());
        assert_eq!(
            ServiceDesc::decode(&engine.handle_describe("dyn0").unwrap())
                .unwrap()
                .version,
            "2.0.0"
        );
        // Free one slot and register PROVIDER-owned service; ADMIN may unregister it.
        engine
            .handle_unregister_service(ADMIN, "dyn0", 102)
            .unwrap();
        issue_service_grant(&mut engine, PROVIDER.subject, "ext", ActionMask::ADMIN, 103);
        engine
            .handle_register_service(PROVIDER, sample_service("ext"), 104)
            .unwrap();
        issue_service_grant(&mut engine, CLIENT.subject, "ext", ActionMask::READ, 105);

        // Idempotent dynamic call caches response after CompleteForward and replays immediately.
        let mut idem_req = kv_call("ext", "get", "k");
        idem_req.idempotency_key = Some(777);
        let CallDispatch::Deferred { forward_id, .. } =
            engine.begin_dynamic_call(CLIENT, &idem_req, 106, None)
        else {
            panic!("expected deferred call");
        };
        engine.handle_poll_forward(PROVIDER, 107, 32_768).unwrap();
        engine
            .handle_complete_forward(
                PROVIDER,
                forward_id,
                CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Str(String::from("cached")),
                    audit_seq: 0,
                },
                16,
                108,
            )
            .unwrap();
        let _ = engine.take_completed_forwards();
        let CallDispatch::Immediate(replayed) =
            engine.begin_dynamic_call(CLIENT, &idem_req, 109, None)
        else {
            panic!("expected idempotent replay");
        };
        assert_eq!(replayed.payload, Value::Str(String::from("cached")));

        // Queue capacity cap rejects the (MAX_PENDING_FORWARDS + 1)-th concurrent forward.
        for i in 0..MAX_PENDING_FORWARDS {
            assert!(matches!(
                engine.begin_dynamic_call(
                    CLIENT,
                    &kv_call("ext", "get", &format!("k{i}")),
                    200,
                    None
                ),
                CallDispatch::Deferred { .. }
            ));
        }
        let CallDispatch::Immediate(full_resp) =
            engine.begin_dynamic_call(CLIENT, &kv_call("ext", "get", "overflow"), 200, None)
        else {
            panic!("expected queue full refusal");
        };
        assert_eq!(full_resp.status, Err(RBusError::Full));

        // Revoking CLIENT's subject blocks subsequent dynamic calls fail-closed.
        engine
            .handle_revoke_subject(ADMIN, CLIENT.subject, 201)
            .unwrap();
        let CallDispatch::Immediate(revoked) =
            engine.begin_dynamic_call(CLIENT, &kv_call("ext", "get", "post_revoke"), 202, None)
        else {
            panic!("expected revoked refusal");
        };
        assert_eq!(revoked.status, Err(RBusError::Revoked));

        // ADMIN can unregister PROVIDER's service and cancel all pending forwards.
        let (cancelled, _) = engine.handle_unregister_service(ADMIN, "ext", 203).unwrap();
        assert_eq!(cancelled as usize, MAX_PENDING_FORWARDS);
    }
}
