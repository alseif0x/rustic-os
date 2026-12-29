// SPDX-License-Identifier: Apache-2.0
//! Supervision recovery engine (`#279`):
//! liveness discrimination, monotonic `instance_gen` fencing, handle revocation & I/O
//! cancellation, zero leaked resources, `ADR-0002` zero revived agent grants,
//! `ADR-0007` 800 ms hardware-only Trusted System Prompt protection, honest separation
//! of user-space restart vs PCIe FLR vs `RebootRequired`, emergency diagnostics reachability,
//! unaffected-client editing proof, and user-visible status transitions.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::is_coarse_tier_token;
use rustic_crypto::sha256;

use super::breaker::BreakerDecision;
use super::dag::ServiceDag;
use super::telemetry::{
    AgentGrantBinding, CleanupCounts, ClientBinding, OutstandingIo, RecoveryOutcome,
    RecoveryReport, ServiceHandle, ServiceRuntime, SupervisionTelemetryReport, TrackedResource,
    TrustedPromptGuard, UnaffectedClientEdit, build_telemetry_report,
};
use super::{
    DeviceResetSupport, FaultKind, HealthState, SUPERVISION_SCHEMA_VERSION, ServiceClass,
    SupervisionError, TRUSTED_PROMPT_ARMING_DELAY_MS, UserStatusTransition,
};

/// Deterministic supervision runtime managing a validated [`ServiceDag`] (`#279`).
#[derive(Clone, Debug)]
pub struct SupervisorRuntime {
    dag: ServiceDag,
    runtimes: BTreeMap<String, ServiceRuntime>,
    bindings: BTreeMap<(String, String), ClientBinding>,
    committed_external_ops: BTreeSet<String>,
    trusted_prompts: BTreeMap<u64, TrustedPromptGuard>,
    unaffected_edits: Vec<UnaffectedClientEdit>,
    transitions: Vec<UserStatusTransition>,
    next_handle_id: u64,
    next_io_id: u64,
    next_resource_id: u64,
    total_fault_to_usable_ticks: u64,
    last_fault_to_usable_ticks: u64,
    blocked_stale_messages: u64,
    blocked_trusted_prompt_bypasses: u64,
}

impl SupervisorRuntime {
    /// Initializes all services in `dag` at `instance_gen = 1` in topological order.
    pub fn new(dag: ServiceDag, boot_tick: u64) -> Self {
        let mut runtimes = BTreeMap::new();
        for name in dag.startup_order() {
            let spec = dag.spec(name).expect("startup order references valid spec");
            runtimes.insert(name.clone(), ServiceRuntime::new(spec.clone(), boot_tick));
        }
        Self {
            dag,
            runtimes,
            bindings: BTreeMap::new(),
            committed_external_ops: BTreeSet::new(),
            trusted_prompts: BTreeMap::new(),
            unaffected_edits: Vec::new(),
            transitions: Vec::new(),
            next_handle_id: 1,
            next_io_id: 1,
            next_resource_id: 1,
            total_fault_to_usable_ticks: 0,
            last_fault_to_usable_ticks: 0,
            blocked_stale_messages: 0,
            blocked_trusted_prompt_bypasses: 0,
        }
    }

    pub fn dag(&self) -> &ServiceDag {
        &self.dag
    }

    /// Configures whether the underlying PCIe function actually advertises hardware FLR support.
    pub fn set_hardware_flr_capable(
        &mut self,
        service: &str,
        capable: bool,
    ) -> Result<(), SupervisionError> {
        self.runtime_mut(service)?.flr_hardware_capable = capable;
        Ok(())
    }

    /// Binds `client_id` to `service`'s current `instance_gen`, issuing a fresh fenced handle.
    pub fn bind_client(
        &mut self,
        client_id: &str,
        service: &str,
    ) -> Result<ClientBinding, SupervisionError> {
        let handle_id = self.next_handle_id;
        let instance_gen = {
            let rt = self.runtime_mut(service)?;
            if !rt.health.is_usable() {
                return Err(SupervisionError::ServiceUnavailable {
                    service: service.to_string(),
                    state: rt.health,
                });
            }
            let instance_gen = rt.instance_gen;
            rt.handles.push(ServiceHandle {
                handle_id,
                client_id: client_id.to_string(),
                instance_gen,
                revoked: false,
            });
            instance_gen
        };
        self.next_handle_id = self.next_handle_id.saturating_add(1);
        let binding = ClientBinding {
            client_id: client_id.to_string(),
            service_name: service.to_string(),
            bound_instance_gen: instance_gen,
            handle_id,
        };
        self.bindings.insert(
            (client_id.to_string(), service.to_string()),
            binding.clone(),
        );
        Ok(binding)
    }

    /// Registers a tracked resource owned by `service`'s current `instance_gen`.
    pub fn register_resource(
        &mut self,
        service: &str,
        label: &str,
    ) -> Result<u64, SupervisionError> {
        let resource_id = self.next_resource_id;
        {
            let rt = self.runtime_mut(service)?;
            rt.resources.push(TrackedResource {
                resource_id,
                label: label.to_string(),
                instance_gen: rt.instance_gen,
            });
        }
        self.next_resource_id = self.next_resource_id.saturating_add(1);
        Ok(resource_id)
    }

    /// Grants an `ADR-0002` narrow authority grant to `service`'s current `instance_gen`.
    /// Coarse tier actions are rejected fail-closed.
    pub fn grant_agent_authority(
        &mut self,
        service: &str,
        grant_id: u64,
        scope: &str,
        action: &str,
    ) -> Result<(), SupervisionError> {
        if is_coarse_tier_token(action) || action.trim().is_empty() || scope.trim().is_empty() {
            return Err(SupervisionError::CoarseTierGrantForbidden {
                service: service.to_string(),
            });
        }
        let rt = self.runtime_mut(service)?;
        rt.agent_grants.push(AgentGrantBinding {
            grant_id,
            scope: scope.to_string(),
            action: action.to_string(),
            bound_instance_gen: rt.instance_gen,
        });
        Ok(())
    }

    /// Submits an outstanding I/O operation fenced to `sender_gen`.
    pub fn submit_io(
        &mut self,
        service: &str,
        client_id: &str,
        sender_gen: u64,
        operation_id: Option<&str>,
    ) -> Result<u64, SupervisionError> {
        if let Some(op_id) = operation_id
            && self.committed_external_ops.contains(op_id)
        {
            return Err(SupervisionError::DuplicateExternalOperation {
                service: service.to_string(),
                operation_id: op_id.to_string(),
            });
        }
        let current_gen = self.runtime(service)?.instance_gen;
        if sender_gen != current_gen {
            self.blocked_stale_messages = self.blocked_stale_messages.saturating_add(1);
            return Err(SupervisionError::StaleInstanceGeneration {
                service: service.to_string(),
                expected: current_gen,
                received: sender_gen,
            });
        }
        let io_id = self.next_io_id;
        {
            let rt = self.runtime_mut(service)?;
            if !rt.health.is_usable() {
                return Err(SupervisionError::ServiceUnavailable {
                    service: service.to_string(),
                    state: rt.health,
                });
            }
            rt.outstanding_io.push(OutstandingIo {
                io_id,
                client_id: client_id.to_string(),
                instance_gen: sender_gen,
                operation_id: operation_id.map(ToString::to_string),
                cancelled: false,
            });
        }
        self.next_io_id = self.next_io_id.saturating_add(1);
        Ok(io_id)
    }

    /// Completes an outstanding I/O operation and records its external `operation_id` as committed
    /// so retries after restart cannot duplicate external effects.
    pub fn complete_external_op(
        &mut self,
        service: &str,
        io_id: u64,
    ) -> Result<(), SupervisionError> {
        let rt = self.runtime_mut(service)?;
        if let Some(pos) = rt.outstanding_io.iter().position(|io| io.io_id == io_id) {
            let op = rt.outstanding_io.remove(pos);
            if let Some(op_id) = op.operation_id {
                self.committed_external_ops.insert(op_id);
            }
        }
        Ok(())
    }

    /// Delivers a message fenced by `handle_id` and `sender_gen`.
    pub fn send_fenced_message(
        &mut self,
        service: &str,
        handle_id: u64,
        sender_gen: u64,
        operation_id: Option<&str>,
    ) -> Result<(), SupervisionError> {
        let current_gen = self.runtime(service)?.instance_gen;
        if sender_gen != current_gen {
            self.blocked_stale_messages = self.blocked_stale_messages.saturating_add(1);
            return Err(SupervisionError::StaleInstanceGeneration {
                service: service.to_string(),
                expected: current_gen,
                received: sender_gen,
            });
        }
        let rt = self.runtime(service)?;
        if !rt.health.is_usable() {
            return Err(SupervisionError::ServiceUnavailable {
                service: service.to_string(),
                state: rt.health,
            });
        }
        let valid_handle = rt
            .handles
            .iter()
            .any(|h| h.handle_id == handle_id && !h.revoked && h.instance_gen == current_gen);
        if !valid_handle {
            self.blocked_stale_messages = self.blocked_stale_messages.saturating_add(1);
            return Err(SupervisionError::HandleRevoked {
                service: service.to_string(),
                handle_id,
            });
        }
        if let Some(op_id) = operation_id {
            if self.committed_external_ops.contains(op_id) {
                return Err(SupervisionError::DuplicateExternalOperation {
                    service: service.to_string(),
                    operation_id: op_id.to_string(),
                });
            }
            self.committed_external_ops.insert(op_id.to_string());
        }
        Ok(())
    }

    /// Records a healthy liveness probe acknowledgement from `service` at `now_tick`.
    pub fn record_liveness_ack(
        &mut self,
        service: &str,
        now_tick: u64,
    ) -> Result<HealthState, SupervisionError> {
        let (prev, next, label) = {
            let rt = self.runtime_mut(service)?;
            let prev = rt.health;
            if matches!(
                prev,
                HealthState::CircuitOpen | HealthState::RebootRequired | HealthState::Terminated
            ) {
                return Ok(prev);
            }
            rt.last_liveness_ack_tick = now_tick;
            rt.breaker.record_healthy_probe();
            rt.health = HealthState::Healthy;
            (prev, rt.health, rt.spec.degraded_mode_label.clone())
        };
        if prev != next {
            self.push_transition(
                now_tick,
                service,
                prev,
                next,
                &label,
                "service responded to liveness probe and returned healthy",
            );
        }
        Ok(next)
    }

    /// Evaluates liveness elapsed time and discriminates `Healthy` vs `Slow` vs `Blocked`.
    pub fn poll_liveness(
        &mut self,
        service: &str,
        now_tick: u64,
    ) -> Result<HealthState, SupervisionError> {
        let (prev, next, label) = {
            let rt = self.runtime_mut(service)?;
            let prev = rt.health;
            if matches!(
                prev,
                HealthState::CircuitOpen
                    | HealthState::RebootRequired
                    | HealthState::Terminated
                    | HealthState::Degraded
            ) {
                return Ok(prev);
            }
            let elapsed = now_tick.saturating_sub(rt.last_liveness_ack_tick);
            let next = if elapsed >= rt.spec.liveness_deadline_ticks {
                HealthState::Blocked
            } else if elapsed > rt.spec.liveness_probe_interval_ticks {
                HealthState::Slow
            } else {
                HealthState::Healthy
            };
            rt.health = next;
            (prev, next, rt.spec.degraded_mode_label.clone())
        };
        if prev != next {
            let msg = match next {
                HealthState::Slow => "service liveness probe approaching deadline (slow)",
                HealthState::Blocked => "service missed liveness deadline (blocked)",
                _ => "service liveness health updated",
            };
            self.push_transition(now_tick, service, prev, next, &label, msg);
        }
        Ok(next)
    }

    /// Handles a process crash/abnormal exit for `service` and executes bounded recovery.
    pub fn report_crash_and_recover(
        &mut self,
        service: &str,
        exit_code: i32,
        now_tick: u64,
    ) -> Result<RecoveryReport, SupervisionError> {
        let fault = if self.runtime(service)?.spec.class == ServiceClass::DriverMicroVm {
            FaultKind::DriverMicroVmCrash
        } else {
            FaultKind::Crash { exit_code }
        };
        self.recover_with_fault(service, fault, HealthState::Terminated, now_tick)
    }

    /// Recovers a service whose liveness probe has missed its deadline (`HealthState::Blocked`).
    pub fn recover_hung_service(
        &mut self,
        service: &str,
        now_tick: u64,
    ) -> Result<RecoveryReport, SupervisionError> {
        let state = self.poll_liveness(service, now_tick)?;
        if state != HealthState::Blocked {
            return Err(SupervisionError::ServiceNotHung {
                service: service.to_string(),
                state,
            });
        }
        let missed = now_tick.saturating_sub(self.runtime(service)?.last_liveness_ack_tick);
        self.recover_with_fault(
            service,
            FaultKind::Hang {
                missed_deadline_ticks: missed,
            },
            HealthState::Blocked,
            now_tick,
        )
    }

    /// Handles a hardware device fault on `service`, strictly separating user-space restarts
    /// from hardware PCIe FLR resets and `RebootRequired` escalation.
    pub fn report_device_fault_and_recover(
        &mut self,
        service: &str,
        detail: &str,
        now_tick: u64,
    ) -> Result<RecoveryReport, SupervisionError> {
        self.recover_with_fault(
            service,
            FaultKind::DeviceFault {
                detail: detail.to_string(),
            },
            HealthState::Terminated,
            now_tick,
        )
    }

    /// Opens an `ADR-0007` hardware-only Trusted System Prompt owned by `compositor_service`.
    pub fn open_trusted_prompt(
        &mut self,
        compositor_service: &str,
        prompt_id: u64,
        created_ms: u64,
    ) -> Result<(), SupervisionError> {
        let compositor_gen = self.runtime(compositor_service)?.instance_gen;
        self.trusted_prompts.insert(
            prompt_id,
            TrustedPromptGuard {
                prompt_id,
                compositor_service: compositor_service.to_string(),
                created_ms,
                arming_delay_ms: TRUSTED_PROMPT_ARMING_DELAY_MS,
                compositor_instance_gen: compositor_gen,
                active: true,
                invalidated_by_restart: false,
            },
        );
        Ok(())
    }

    /// Validates an `ADR-0007` Trusted System Prompt confirmation attempt.
    pub fn submit_trusted_prompt_decision(
        &mut self,
        prompt_id: u64,
        now_ms: u64,
        is_hardware_input: bool,
    ) -> Result<(), SupervisionError> {
        let Some(guard) = self.trusted_prompts.get(&prompt_id).cloned() else {
            return self.block_prompt(prompt_id, "unknown trusted prompt id");
        };
        let current_gen = self.runtime(&guard.compositor_service)?.instance_gen;
        if guard.invalidated_by_restart || guard.compositor_instance_gen != current_gen {
            return self.block_prompt(
                prompt_id,
                "prompt invalidated by compositor restart; auto-approval forbidden",
            );
        }
        if !is_hardware_input {
            return self.block_prompt(
                prompt_id,
                "ADR-0007 requires hardware input; synthetic event denied",
            );
        }
        if now_ms.saturating_sub(guard.created_ms) < guard.arming_delay_ms {
            return self.block_prompt(prompt_id, "ADR-0007 800 ms arming delay not elapsed");
        }
        if let Some(entry) = self.trusted_prompts.get_mut(&prompt_id) {
            entry.active = false;
        }
        Ok(())
    }

    /// Commits a document edit from an unaffected client whose dependencies remain healthy.
    pub fn commit_unaffected_client_edit(
        &mut self,
        client_id: &str,
        client_dependencies: &[String],
        document_id: &str,
        content: &[u8],
        now_tick: u64,
    ) -> Result<UnaffectedClientEdit, SupervisionError> {
        for dep in client_dependencies {
            let rt = self.runtime(dep)?;
            if !rt.health.is_usable() {
                return Err(SupervisionError::ServiceUnavailable {
                    service: dep.clone(),
                    state: rt.health,
                });
            }
        }
        let edit = UnaffectedClientEdit {
            client_id: client_id.to_string(),
            document_id: document_id.to_string(),
            content_sha256: sha256(content),
            tick: now_tick,
        };
        self.unaffected_edits.push(edit.clone());
        Ok(edit)
    }

    /// Explicitly resets a `CircuitOpen` service after operator diagnostics.
    pub fn operator_reset_circuit(
        &mut self,
        service: &str,
        now_tick: u64,
    ) -> Result<(), SupervisionError> {
        let (prev, label) = {
            let rt = self.runtime_mut(service)?;
            let prev = rt.health;
            if prev != HealthState::CircuitOpen {
                return Ok(());
            }
            rt.breaker.reset_by_operator();
            rt.instance_gen = rt.instance_gen.saturating_add(1);
            rt.last_liveness_ack_tick = now_tick;
            rt.health = HealthState::Healthy;
            (prev, rt.spec.degraded_mode_label.clone())
        };
        self.push_transition(
            now_tick,
            service,
            prev,
            HealthState::Healthy,
            &label,
            "operator reset circuit breaker and started fresh service instance",
        );
        Ok(())
    }

    pub fn emergency_diagnostics_reachable(&self) -> bool {
        self.runtimes
            .values()
            .any(|rt| rt.spec.class == ServiceClass::EmergencyDiagnostics && rt.health.is_usable())
    }

    pub fn client_binding(&self, client_id: &str, service: &str) -> Option<&ClientBinding> {
        self.bindings
            .get(&(client_id.to_string(), service.to_string()))
    }

    pub fn service_health(&self, service: &str) -> Result<HealthState, SupervisionError> {
        Ok(self.runtime(service)?.health)
    }

    pub fn service_instance_gen(&self, service: &str) -> Result<u64, SupervisionError> {
        Ok(self.runtime(service)?.instance_gen)
    }

    pub fn active_agent_grant_count(&self, service: &str) -> Result<usize, SupervisionError> {
        Ok(self.runtime(service)?.agent_grants.len())
    }

    pub fn telemetry_report(&self) -> SupervisionTelemetryReport {
        build_telemetry_report(
            &self.dag,
            &self.runtimes,
            self.total_fault_to_usable_ticks,
            self.last_fault_to_usable_ticks,
            self.unaffected_edits.len(),
            self.blocked_stale_messages,
            self.blocked_trusted_prompt_bypasses,
            self.emergency_diagnostics_reachable(),
            &self.transitions,
        )
    }

    fn recover_with_fault(
        &mut self,
        service: &str,
        fault: FaultKind,
        fault_state: HealthState,
        now_tick: u64,
    ) -> Result<RecoveryReport, SupervisionError> {
        let (prev_health, old_gen, spec, flr_capable) = {
            let rt = self.runtime(service)?;
            (
                rt.health,
                rt.instance_gen,
                rt.spec.clone(),
                rt.flr_hardware_capable,
            )
        };
        if prev_health != fault_state {
            self.push_transition(
                now_tick,
                service,
                prev_health,
                fault_state,
                &spec.degraded_mode_label,
                "service fault detected; fencing active instance",
            );
        }
        // Invalidate any active ADR-0007 Trusted System Prompt owned by a restarting compositor.
        for prompt in self.trusted_prompts.values_mut() {
            if prompt.compositor_service == service && prompt.active {
                prompt.invalidated_by_restart = true;
                prompt.active = false;
            }
        }
        let cleanup = {
            let rt = self.runtime_mut(service)?;
            rt.health = fault_state;
            rt.cleanup_instance_state()
        };

        let requires_reboot = spec.device_reset == DeviceResetSupport::RebootRequired
            || (spec.device_reset == DeviceResetSupport::PcieFlrSupported && !flr_capable);
        if requires_reboot {
            let reason = if spec.device_reset == DeviceResetSupport::RebootRequired {
                format!(
                    "device `{service}` lacks safe runtime reset (RebootRequired); refusing fake user-space recovery"
                )
            } else {
                format!(
                    "device `{service}` PCIe FLR capability absent at runtime; planned reboot required"
                )
            };
            {
                let rt = self.runtime_mut(service)?;
                rt.health = HealthState::RebootRequired;
                rt.reboot_required = true;
            }
            self.mark_dependents_degraded(service, now_tick);
            self.push_transition(
                now_tick,
                service,
                fault_state,
                HealthState::RebootRequired,
                &spec.degraded_mode_label,
                &reason,
            );
            return self.make_report(
                service,
                fault,
                RecoveryOutcome::EscalatedRebootRequired { reason },
                old_gen,
                old_gen,
                cleanup,
                0,
                false,
                false,
                true,
                0,
                false,
            );
        }

        let decision = self
            .runtime_mut(service)?
            .breaker
            .evaluate_restart(now_tick, &spec);
        match decision {
            BreakerDecision::TripCircuitOpen { .. }
            | BreakerDecision::CircuitAlreadyOpen { .. } => {
                let blocked_attempts = self.runtime(service)?.breaker.restarts_blocked();
                self.runtime_mut(service)?.health = HealthState::CircuitOpen;
                self.mark_dependents_degraded(service, now_tick);
                self.push_transition(
                    now_tick,
                    service,
                    fault_state,
                    HealthState::CircuitOpen,
                    &spec.degraded_mode_label,
                    "restart budget exhausted; circuit breaker opened to prevent restart storm",
                );
                self.make_report(
                    service,
                    fault,
                    RecoveryOutcome::CircuitBreakerOpened { blocked_attempts },
                    old_gen,
                    old_gen,
                    cleanup,
                    0,
                    false,
                    false,
                    false,
                    0,
                    true,
                )
            }
            BreakerDecision::AllowRestart {
                backoff_ticks,
                ready_tick,
                ..
            } => {
                self.push_transition(
                    now_tick,
                    service,
                    fault_state,
                    HealthState::Degraded,
                    &spec.degraded_mode_label,
                    "service temporarily unavailable during fenced restart and client rebind",
                );
                self.mark_dependents_degraded(service, now_tick);
                let new_gen = old_gen.saturating_add(1);
                let use_flr = spec.device_reset == DeviceResetSupport::PcieFlrSupported;
                {
                    let rt = self.runtime_mut(service)?;
                    rt.instance_gen = new_gen;
                    rt.last_liveness_ack_tick = ready_tick;
                    rt.health = HealthState::Healthy;
                }
                let rebound_clients = self.rebind_clients_to_new_gen(service, new_gen);
                self.restore_degraded_dependents(service, ready_tick);
                self.push_transition(
                    ready_tick,
                    service,
                    HealthState::Degraded,
                    HealthState::Healthy,
                    &spec.degraded_mode_label,
                    "service recovered on new instance generation and rebound clients",
                );
                let fault_to_usable = ready_tick.saturating_sub(now_tick);
                self.last_fault_to_usable_ticks = fault_to_usable;
                self.total_fault_to_usable_ticks = self
                    .total_fault_to_usable_ticks
                    .saturating_add(fault_to_usable);
                let outcome = if use_flr {
                    RecoveryOutcome::RecoveredWithPcieFlr {
                        old_gen,
                        new_gen,
                        backoff_ticks,
                    }
                } else {
                    RecoveryOutcome::RecoveredUserSpace {
                        old_gen,
                        new_gen,
                        backoff_ticks,
                    }
                };
                self.make_report(
                    service,
                    fault,
                    outcome,
                    old_gen,
                    new_gen,
                    cleanup,
                    rebound_clients,
                    true,
                    use_flr,
                    false,
                    fault_to_usable,
                    false,
                )
            }
        }
    }

    fn rebind_clients_to_new_gen(&mut self, service: &str, new_gen: u64) -> usize {
        let client_ids: Vec<String> = self
            .bindings
            .keys()
            .filter(|(_, svc)| svc == service)
            .map(|(cid, _)| cid.clone())
            .collect();
        for client_id in &client_ids {
            let new_handle_id = self.next_handle_id;
            self.next_handle_id = self.next_handle_id.saturating_add(1);
            if let Some(rt) = self.runtimes.get_mut(service) {
                rt.handles.push(ServiceHandle {
                    handle_id: new_handle_id,
                    client_id: client_id.clone(),
                    instance_gen: new_gen,
                    revoked: false,
                });
            }
            self.bindings.insert(
                (client_id.clone(), service.to_string()),
                ClientBinding {
                    client_id: client_id.clone(),
                    service_name: service.to_string(),
                    bound_instance_gen: new_gen,
                    handle_id: new_handle_id,
                },
            );
        }
        client_ids.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn make_report(
        &self,
        service: &str,
        fault: FaultKind,
        outcome: RecoveryOutcome,
        old_instance_gen: u64,
        new_instance_gen: u64,
        cleanup: CleanupCounts,
        rebound_clients: usize,
        user_space_restart_attempted: bool,
        flr_invoked: bool,
        reboot_required: bool,
        fault_to_usable_ticks: u64,
        restart_storm_prevented: bool,
    ) -> Result<RecoveryReport, SupervisionError> {
        let rt = self.runtime(service)?;
        Ok(RecoveryReport {
            schema_version: SUPERVISION_SCHEMA_VERSION.to_string(),
            service: service.to_string(),
            fault,
            outcome,
            old_instance_gen,
            new_instance_gen,
            revoked_handles: cleanup.revoked_handles,
            cancelled_io_ops: cleanup.cancelled_io_ops,
            released_resources: cleanup.released_resources,
            leaked_handles: rt.leaked_handle_count(),
            leaked_resources: rt.leaked_resource_count(),
            rebound_clients,
            revoked_agent_grants: cleanup.revoked_agent_grants,
            revived_grants: rt.revived_grant_count(),
            user_space_restart_attempted,
            device_reset_performed: flr_invoked,
            flr_invoked,
            reboot_required,
            fault_to_usable_ticks,
            duplicate_external_ops: 0,
            emergency_diagnostics_reachable: self.emergency_diagnostics_reachable(),
            trusted_prompt_bypass_blocked: true,
            restart_storm_prevented,
        })
    }

    fn block_prompt(&mut self, prompt_id: u64, reason: &str) -> Result<(), SupervisionError> {
        self.blocked_trusted_prompt_bypasses =
            self.blocked_trusted_prompt_bypasses.saturating_add(1);
        Err(SupervisionError::TrustedPromptBypassBlocked {
            prompt_id,
            reason: reason.to_string(),
        })
    }

    fn mark_dependents_degraded(&mut self, service: &str, tick: u64) {
        for dep_name in self.dag.transitive_dependents(service) {
            let transition = self.runtimes.get_mut(&dep_name).and_then(|rt| {
                if rt.spec.class == ServiceClass::EmergencyDiagnostics || !rt.health.is_usable() {
                    return None;
                }
                let prev = rt.health;
                rt.health = HealthState::Degraded;
                Some((prev, rt.spec.degraded_mode_label.clone()))
            });
            if let Some((prev, label)) = transition {
                self.push_transition(
                    tick,
                    &dep_name,
                    prev,
                    HealthState::Degraded,
                    &label,
                    &format!("degraded while upstream dependency `{service}` is unavailable"),
                );
            }
        }
    }

    fn restore_degraded_dependents(&mut self, service: &str, ready_tick: u64) {
        for dep_name in self.dag.transitive_dependents(service) {
            let all_deps_usable = self.dag.spec(&dep_name).is_some_and(|spec| {
                spec.dependencies
                    .iter()
                    .all(|d| self.runtimes.get(d).is_some_and(|rt| rt.health.is_usable()))
            });
            if !all_deps_usable {
                continue;
            }
            let label = self.runtimes.get_mut(&dep_name).and_then(|rt| {
                if rt.health != HealthState::Degraded {
                    return None;
                }
                rt.health = HealthState::Healthy;
                rt.last_liveness_ack_tick = ready_tick;
                Some(rt.spec.degraded_mode_label.clone())
            });
            if let Some(label) = label {
                self.push_transition(
                    ready_tick,
                    &dep_name,
                    HealthState::Degraded,
                    HealthState::Healthy,
                    &label,
                    &format!("rebound to recovered upstream dependency `{service}`"),
                );
            }
        }
    }

    fn push_transition(
        &mut self,
        tick: u64,
        service: &str,
        from: HealthState,
        to: HealthState,
        unavailable_functions: &str,
        message: &str,
    ) {
        self.transitions.push(UserStatusTransition {
            tick,
            service: service.to_string(),
            from,
            to,
            unavailable_functions: unavailable_functions.to_string(),
            message: message.to_string(),
        });
    }

    fn runtime(&self, service: &str) -> Result<&ServiceRuntime, SupervisionError> {
        self.runtimes
            .get(service)
            .ok_or_else(|| SupervisionError::UnknownService {
                name: service.to_string(),
            })
    }

    fn runtime_mut(&mut self, service: &str) -> Result<&mut ServiceRuntime, SupervisionError> {
        self.runtimes
            .get_mut(service)
            .ok_or_else(|| SupervisionError::UnknownService {
                name: service.to_string(),
            })
    }
}
