// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Declarative Supervision DAG, Liveness Discrimination,
//! Instance-Generation Fencing, Circuit Breaker, and Honest Device Recovery (`#279`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - Declarative acyclic service dependency graph ([`ServiceDag`]) rejecting cyclic
//!   dependencies fail-closed and driving deterministic startup/dependent rebind order.
//! - Explicit health-state discrimination ([`HealthState`]): `Healthy`, `Slow`, `Blocked`,
//!   `Terminated`, `Degraded`, `CircuitOpen`, and `RebootRequired`.
//! - Per-service monotonic `instance_gen: u64` fencing across crashes and hangs: revokes
//!   stale handles, cancels outstanding I/O, releases tracked resources (`leaked_handles == 0`),
//!   rebinds clients, and rejects late messages from prior instances with
//!   [`SupervisionError::StaleInstanceGeneration`].
//! - Bounded exponential backoff and sliding-window restart budget ([`RestartBreaker`])
//!   opening `CircuitOpen` with zero restart storm, zero duplicate external operations,
//!   zero revived `ADR-0002` agent grants (`revived_grants == 0`), reachable emergency
//!   diagnostics, and unbypassable `ADR-0007` 800 ms hardware-only Trusted System Prompts.
//! - Explicit separation of user-space process restart vs actual hardware device recovery:
//!   refuses to fake GPU/hardware device recovery without hardware reset support
//!   ([`DeviceResetSupport::RebootRequired`]).

mod breaker;
mod dag;
mod recovery;
mod telemetry;

use alloc::string::String;
use alloc::vec::Vec;

pub use breaker::{BreakerDecision, RestartBreaker, compute_backoff_ticks};
pub use dag::ServiceDag;
pub use recovery::SupervisorRuntime;
pub use telemetry::{
    AgentGrantBinding, ClientBinding, OutstandingIo, RecoveryOutcome, RecoveryReport,
    ServiceHandle, ServiceStatusSnapshot, SupervisionTelemetryReport, TrackedResource,
    TrustedPromptGuard, UnaffectedClientEdit,
};

/// Stable versioned schema identifier for `#279` declarative supervision telemetry & reports.
pub const SUPERVISION_SCHEMA_VERSION: &str = "continuum-supervision-v1";

/// `ADR-0007` mandatory anti-clickjacking arming delay (800 ms) enforced across restarts.
pub const TRUSTED_PROMPT_ARMING_DELAY_MS: u64 = 800;

/// Default service name for emergency diagnostics that must remain reachable under breaker trips.
pub const DEFAULT_EMERGENCY_DIAGNOSTICS_SERVICE: &str = "emergency-diagnostics";

/// Hardware reset capability boundary separating user-space restarts from device recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeviceResetSupport {
    /// Pure software service with no hardware device ownership.
    None,
    /// User-space service or virtualized domain recoverable via clean process restart + rebind.
    UserSpaceRebind,
    /// PCIe function advertising hardware Function Level Reset (FLR) support.
    PcieFlrSupported,
    /// Hardware device lacking safe runtime reset (e.g., GPU without FLR); requires reboot.
    RebootRequired,
}

impl DeviceResetSupport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::UserSpaceRebind => "user_space_rebind",
            Self::PcieFlrSupported => "pcie_flr_supported",
            Self::RebootRequired => "reboot_required",
        }
    }
}

/// Functional class of a supervised service in the RusticOS service DAG.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceClass {
    FixtureService,
    Audio,
    Wifi,
    DriverMicroVm,
    AppSession,
    Agent,
    Compositor,
    GpuDevice,
    EmergencyDiagnostics,
    SystemService,
}

impl ServiceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FixtureService => "fixture_service",
            Self::Audio => "audio",
            Self::Wifi => "wifi",
            Self::DriverMicroVm => "driver_microvm",
            Self::AppSession => "app_session",
            Self::Agent => "agent",
            Self::Compositor => "compositor",
            Self::GpuDevice => "gpu_device",
            Self::EmergencyDiagnostics => "emergency_diagnostics",
            Self::SystemService => "system_service",
        }
    }
}

/// Explicit discriminated health state of a supervised service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HealthState {
    Healthy,
    Slow,
    Blocked,
    Terminated,
    Degraded,
    CircuitOpen,
    RebootRequired,
}

impl HealthState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Slow => "slow",
            Self::Blocked => "blocked",
            Self::Terminated => "terminated",
            Self::Degraded => "degraded",
            Self::CircuitOpen => "circuit_open",
            Self::RebootRequired => "reboot_required",
        }
    }

    /// Returns `true` when clients can still safely submit work to this service.
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Healthy | Self::Slow)
    }
}

/// Declarative specification for one node in the RusticOS supervision DAG (`#279`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub dependencies: Vec<String>,
    pub owner: String,
    pub liveness_probe_interval_ticks: u64,
    pub liveness_deadline_ticks: u64,
    pub restart_budget_max: u32,
    pub restart_window_ticks: u64,
    pub backoff_base_ticks: u64,
    pub backoff_max_ticks: u64,
    pub degraded_mode_label: String,
    pub device_reset: DeviceResetSupport,
    pub class: ServiceClass,
}

impl ServiceSpec {
    /// Validates static bounds and required fields of this specification fail-closed.
    pub fn validate(&self) -> Result<(), SupervisionError> {
        if self.name.trim().is_empty() {
            return Err(SupervisionError::EmptyServiceName);
        }
        if self.owner.trim().is_empty() {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from("owner must not be empty"),
            });
        }
        if self.degraded_mode_label.trim().is_empty() {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from("degraded_mode_label must not be empty"),
            });
        }
        if self.liveness_probe_interval_ticks == 0 {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from("liveness_probe_interval_ticks must be > 0"),
            });
        }
        if self.liveness_deadline_ticks <= self.liveness_probe_interval_ticks {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from(
                    "liveness_deadline_ticks must exceed liveness_probe_interval_ticks",
                ),
            });
        }
        if self.restart_budget_max > 0 && self.restart_window_ticks == 0 {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from(
                    "restart_window_ticks must be > 0 when restart_budget_max > 0",
                ),
            });
        }
        if self.backoff_base_ticks == 0 {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from("backoff_base_ticks must be > 0"),
            });
        }
        if self.backoff_max_ticks < self.backoff_base_ticks {
            return Err(SupervisionError::InvalidSpec {
                service: self.name.clone(),
                reason: String::from("backoff_max_ticks must be >= backoff_base_ticks"),
            });
        }
        Ok(())
    }
}

/// Fault classification injected into or observed by [`SupervisorRuntime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaultKind {
    Crash { exit_code: i32 },
    Hang { missed_deadline_ticks: u64 },
    DeviceFault { detail: String },
    DriverMicroVmCrash,
}

/// User-visible status transition explaining service health and temporary unavailability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserStatusTransition {
    pub tick: u64,
    pub service: String,
    pub from: HealthState,
    pub to: HealthState,
    pub unavailable_functions: String,
    pub message: String,
}

/// Fail-closed supervision DAG, fencing, breaker, and policy errors (`#279`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupervisionError {
    EmptyServiceName,
    DuplicateService {
        name: String,
    },
    UnknownDependency {
        service: String,
        dependency: String,
    },
    SelfDependency {
        service: String,
    },
    CyclicDependency {
        cycle: Vec<String>,
    },
    InvalidSpec {
        service: String,
        reason: String,
    },
    UnknownService {
        name: String,
    },
    StaleInstanceGeneration {
        service: String,
        expected: u64,
        received: u64,
    },
    HandleRevoked {
        service: String,
        handle_id: u64,
    },
    DuplicateExternalOperation {
        service: String,
        operation_id: String,
    },
    TrustedPromptBypassBlocked {
        prompt_id: u64,
        reason: String,
    },
    CoarseTierGrantForbidden {
        service: String,
    },
    ServiceNotHung {
        service: String,
        state: HealthState,
    },
    ServiceUnavailable {
        service: String,
        state: HealthState,
    },
}

impl SupervisionError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyServiceName => "supervision_empty_service_name",
            Self::DuplicateService { .. } => "supervision_duplicate_service",
            Self::UnknownDependency { .. } => "supervision_unknown_dependency",
            Self::SelfDependency { .. } => "supervision_self_dependency",
            Self::CyclicDependency { .. } => "supervision_cyclic_dependency",
            Self::InvalidSpec { .. } => "supervision_invalid_spec",
            Self::UnknownService { .. } => "supervision_unknown_service",
            Self::StaleInstanceGeneration { .. } => "supervision_stale_instance_generation",
            Self::HandleRevoked { .. } => "supervision_handle_revoked",
            Self::DuplicateExternalOperation { .. } => "supervision_duplicate_external_operation",
            Self::TrustedPromptBypassBlocked { .. } => "supervision_trusted_prompt_bypass_blocked",
            Self::CoarseTierGrantForbidden { .. } => "supervision_coarse_tier_grant_forbidden",
            Self::ServiceNotHung { .. } => "supervision_service_not_hung",
            Self::ServiceUnavailable { .. } => "supervision_service_unavailable",
        }
    }
}
