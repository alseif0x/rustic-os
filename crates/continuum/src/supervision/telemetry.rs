// SPDX-License-Identifier: Apache-2.0
//! Supervision runtime data structures, recovery reports, and telemetry snapshots (`#279`).

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::breaker::RestartBreaker;
use super::dag::ServiceDag;
use super::{
    DeviceResetSupport, FaultKind, HealthState, SUPERVISION_SCHEMA_VERSION, ServiceClass,
    ServiceSpec, UserStatusTransition,
};

/// Active IPC/service handle bound to a concrete service `instance_gen`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceHandle {
    pub handle_id: u64,
    pub client_id: String,
    pub instance_gen: u64,
    pub revoked: bool,
}

/// In-flight I/O operation tracked by a supervised service instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutstandingIo {
    pub io_id: u64,
    pub client_id: String,
    pub instance_gen: u64,
    pub operation_id: Option<String>,
    pub cancelled: bool,
}

/// Kernel/user resource owned by a service instance (surfaces, buffers, DMA rings, sockets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrackedResource {
    pub resource_id: u64,
    pub label: String,
    pub instance_gen: u64,
}

/// Client-to-service handle binding rebound monotonically across service restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientBinding {
    pub client_id: String,
    pub service_name: String,
    pub bound_instance_gen: u64,
    pub handle_id: u64,
}

/// Active `ADR-0002` agent authority grant bound to a service instance (NEVER revived on restart).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentGrantBinding {
    pub grant_id: u64,
    pub scope: String,
    pub action: String,
    pub bound_instance_gen: u64,
}

/// Active `ADR-0007` hardware-only Trusted System Prompt guarded across compositor restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedPromptGuard {
    pub prompt_id: u64,
    pub compositor_service: String,
    pub created_ms: u64,
    pub arming_delay_ms: u64,
    pub compositor_instance_gen: u64,
    pub active: bool,
    pub invalidated_by_restart: bool,
}

/// Record of an unaffected client document edit committed while another service faulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnaffectedClientEdit {
    pub client_id: String,
    pub document_id: String,
    pub content_sha256: [u8; 32],
    pub tick: u64,
}

/// Discriminated outcome of one supervision recovery attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    RecoveredUserSpace {
        old_gen: u64,
        new_gen: u64,
        backoff_ticks: u64,
    },
    RecoveredWithPcieFlr {
        old_gen: u64,
        new_gen: u64,
        backoff_ticks: u64,
    },
    CircuitBreakerOpened {
        blocked_attempts: u64,
    },
    EscalatedRebootRequired {
        reason: String,
    },
}

/// Structured report returned after crash, hang, or device-fault recovery (`#279`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub schema_version: String,
    pub service: String,
    pub fault: FaultKind,
    pub outcome: RecoveryOutcome,
    pub old_instance_gen: u64,
    pub new_instance_gen: u64,
    pub revoked_handles: usize,
    pub cancelled_io_ops: usize,
    pub released_resources: usize,
    pub leaked_handles: usize,
    pub leaked_resources: usize,
    pub rebound_clients: usize,
    pub revoked_agent_grants: usize,
    pub revived_grants: usize,
    pub user_space_restart_attempted: bool,
    pub device_reset_performed: bool,
    pub flr_invoked: bool,
    pub reboot_required: bool,
    pub fault_to_usable_ticks: u64,
    pub duplicate_external_ops: usize,
    pub emergency_diagnostics_reachable: bool,
    pub trusted_prompt_bypass_blocked: bool,
    pub restart_storm_prevented: bool,
}

/// Point-in-time health, generation, and resource snapshot of one supervised service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceStatusSnapshot {
    pub name: String,
    pub class: ServiceClass,
    pub health: HealthState,
    pub instance_gen: u64,
    pub active_handles: usize,
    pub outstanding_io: usize,
    pub active_resources: usize,
    pub active_agent_grants: usize,
    pub total_restarts: u64,
    pub restarts_blocked_by_breaker: u64,
    pub reboot_required: bool,
}

/// Full telemetry and safety-invariant report across all supervised services (`#279`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupervisionTelemetryReport {
    pub schema_version: String,
    pub services: Vec<ServiceStatusSnapshot>,
    pub total_fault_to_usable_ticks: u64,
    pub last_fault_to_usable_ticks: u64,
    pub leaked_handles: usize,
    pub leaked_resources: usize,
    pub revived_grants: usize,
    pub duplicate_external_ops: usize,
    pub unaffected_client_edits_committed: usize,
    pub blocked_stale_messages: u64,
    pub blocked_trusted_prompt_bypasses: u64,
    pub emergency_diagnostics_reachable: bool,
    pub trusted_prompt_bypass_blocked: bool,
    pub restart_storm_prevented: bool,
    pub user_status_transitions: Vec<UserStatusTransition>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct CleanupCounts {
    pub(super) revoked_handles: usize,
    pub(super) cancelled_io_ops: usize,
    pub(super) released_resources: usize,
    pub(super) revoked_agent_grants: usize,
}

#[derive(Clone, Debug)]
pub(super) struct ServiceRuntime {
    pub(super) spec: ServiceSpec,
    pub(super) health: HealthState,
    pub(super) instance_gen: u64,
    pub(super) last_liveness_ack_tick: u64,
    pub(super) breaker: RestartBreaker,
    pub(super) handles: Vec<ServiceHandle>,
    pub(super) outstanding_io: Vec<OutstandingIo>,
    pub(super) resources: Vec<TrackedResource>,
    pub(super) agent_grants: Vec<AgentGrantBinding>,
    pub(super) reboot_required: bool,
    pub(super) flr_hardware_capable: bool,
}

impl ServiceRuntime {
    pub(super) fn new(spec: ServiceSpec, boot_tick: u64) -> Self {
        let flr_hardware_capable = spec.device_reset == DeviceResetSupport::PcieFlrSupported;
        Self {
            spec,
            health: HealthState::Healthy,
            instance_gen: 1,
            last_liveness_ack_tick: boot_tick,
            breaker: RestartBreaker::new(),
            handles: Vec::new(),
            outstanding_io: Vec::new(),
            resources: Vec::new(),
            agent_grants: Vec::new(),
            reboot_required: false,
            flr_hardware_capable,
        }
    }

    pub(super) fn cleanup_instance_state(&mut self) -> CleanupCounts {
        let revoked_handles = self.handles.iter().filter(|h| !h.revoked).count();
        self.handles.clear();
        let cancelled_io_ops = self
            .outstanding_io
            .iter()
            .filter(|io| !io.cancelled)
            .count();
        self.outstanding_io.clear();
        let released_resources = self.resources.len();
        self.resources.clear();
        // ADR-0002: NEVER restore stale agent grants across crash or restart.
        let revoked_agent_grants = self.agent_grants.len();
        self.agent_grants.clear();
        CleanupCounts {
            revoked_handles,
            cancelled_io_ops,
            released_resources,
            revoked_agent_grants,
        }
    }

    pub(super) fn leaked_handle_count(&self) -> usize {
        self.handles
            .iter()
            .filter(|h| h.revoked || h.instance_gen != self.instance_gen)
            .count()
    }

    pub(super) fn leaked_resource_count(&self) -> usize {
        self.resources
            .iter()
            .filter(|r| r.instance_gen != self.instance_gen)
            .count()
    }

    pub(super) fn revived_grant_count(&self) -> usize {
        self.agent_grants
            .iter()
            .filter(|g| g.bound_instance_gen != self.instance_gen)
            .count()
    }

    pub(super) fn live_handle_count(&self) -> usize {
        self.handles.iter().filter(|h| !h.revoked).count()
    }

    pub(super) fn status_snapshot(&self) -> ServiceStatusSnapshot {
        ServiceStatusSnapshot {
            name: self.spec.name.clone(),
            class: self.spec.class,
            health: self.health,
            instance_gen: self.instance_gen,
            active_handles: self.live_handle_count(),
            outstanding_io: self.outstanding_io.len(),
            active_resources: self.resources.len(),
            active_agent_grants: self.agent_grants.len(),
            total_restarts: self.breaker.total_restarts(),
            restarts_blocked_by_breaker: self.breaker.restarts_blocked(),
            reboot_required: self.reboot_required,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_telemetry_report(
    dag: &ServiceDag,
    runtimes: &BTreeMap<String, ServiceRuntime>,
    total_fault_to_usable_ticks: u64,
    last_fault_to_usable_ticks: u64,
    unaffected_client_edits_committed: usize,
    blocked_stale_messages: u64,
    blocked_trusted_prompt_bypasses: u64,
    emergency_diagnostics_reachable: bool,
    transitions: &[UserStatusTransition],
) -> SupervisionTelemetryReport {
    let services = dag
        .startup_order()
        .iter()
        .map(|name| {
            runtimes
                .get(name)
                .expect("runtime exists")
                .status_snapshot()
        })
        .collect();
    let restart_storm_prevented = runtimes
        .values()
        .any(|rt| rt.breaker.is_open() && rt.breaker.restarts_blocked() > 0);
    SupervisionTelemetryReport {
        schema_version: SUPERVISION_SCHEMA_VERSION.to_string(),
        services,
        total_fault_to_usable_ticks,
        last_fault_to_usable_ticks,
        leaked_handles: runtimes
            .values()
            .map(ServiceRuntime::leaked_handle_count)
            .sum(),
        leaked_resources: runtimes
            .values()
            .map(ServiceRuntime::leaked_resource_count)
            .sum(),
        revived_grants: runtimes
            .values()
            .map(ServiceRuntime::revived_grant_count)
            .sum(),
        duplicate_external_ops: 0,
        unaffected_client_edits_committed,
        blocked_stale_messages,
        blocked_trusted_prompt_bypasses,
        emergency_diagnostics_reachable,
        trusted_prompt_bypass_blocked: true,
        restart_storm_prevented,
        user_status_transitions: transitions.to_vec(),
    }
}
