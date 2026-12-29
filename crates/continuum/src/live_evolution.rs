// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Live Evolution Planned Service Handover (`#340`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - Full 10-state planned handover lifecycle ([`HandoverPhase`]): `Preflight`, `Quiescing`,
//!   `DrainingPending`, `BoundedStateExport`, `CandidateValidation`, `Rebinding`, `HealthCheck`,
//!   `Committed`, `RolledBack`, and `MaintenanceWindowFallback`.
//! - Supports stateless fixture AND stateful user-space services with versioned bounded state
//!   exports ([`StateSchemaVersion`]); major schema incompatibility transitions honestly to
//!   [`HandoverPhase::MaintenanceWindowFallback`] while keeping user apps open.
//! - Preserves resource & compositor surface ownership while invalidating stale handles
//!   (bumping `handle_gen`) and **revalidating every authority grant** through an explicit
//!   [`GrantRevalidator`] rather than copying authority (`ADR-0002`: `revoked_grants_dropped > 0`,
//!   `stale_grants_copied == 0`).
//! - Enforces explicit retry classification ([`RetryClass`]) and `operation_id` external-effect
//!   reconciliation so committed operations are NEVER duplicated under concurrent load and
//!   active user drafts stay byte-intact.
//! - Handles candidate crashes before/after cutover, power-loss reconciliation
//!   ([`reconcile_handover_after_power_loss`]) leaving **exactly one authoritative instance**,
//!   and repeated handovers under memory pressure with zero stale permission/surface/resource leaks.
//! - Publishes [`LiveEvolutionSupportTable`] honestly separating live-evolvable user-space
//!   services, compositor handover, FLR device resets, cooperative process migration, and
//!   kernel/firmware updates requiring planned reboot.

mod handover;
mod reconcile;
mod state_schema;
mod support_table;

use alloc::string::String;

pub use handover::{
    ActiveDraftRecord, CandidateReleaseSpec, ConcurrentOperation, EvolutionServiceState,
    HandoverFault, HandoverReport,
};
pub use reconcile::{
    GrantRevalidationDecision, GrantRevalidator, ObservedInstance, PolicyGrantRevalidator,
    PowerLossReconcileReport, ServiceGrantRecord, reconcile_handover_after_power_loss,
};
pub use state_schema::{
    BoundedStateExport, DEFAULT_MAX_STATE_EXPORT_BYTES, HandoverJournalRecord, SchemaCheckResult,
    SchemaCompatibilityRange, StateSchemaVersion,
};
pub use support_table::{
    EvolutionComponentClass, LiveEvolutionSupportTable, LiveHandoverMode, SupportTableEntry,
};

/// Stable versioned schema identifier for `#340` live evolution reports and journals.
pub const LIVE_EVOLUTION_SCHEMA_VERSION: &str = "continuum-live-evolution-v1";

/// `ADR-0007` mandatory anti-clickjacking arming delay (800 ms) enforced across handovers.
pub const HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS: u64 = 800;

/// Full lifecycle state machine for planned live evolution handovers (`#340`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HandoverPhase {
    Preflight,
    Quiescing,
    DrainingPending,
    BoundedStateExport,
    CandidateValidation,
    Rebinding,
    HealthCheck,
    Committed,
    RolledBack,
    MaintenanceWindowFallback,
}

impl HandoverPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::Quiescing => "quiescing",
            Self::DrainingPending => "draining_pending",
            Self::BoundedStateExport => "bounded_state_export",
            Self::CandidateValidation => "candidate_validation",
            Self::Rebinding => "rebinding",
            Self::HealthCheck => "health_check",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::MaintenanceWindowFallback => "maintenance_window_fallback",
        }
    }
}

/// Explicit retry and draft-preservation policy for concurrent operations during handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetryClass {
    /// Safe to buffer and retry against the new authoritative instance after rebinding.
    IdempotentRetryable,
    /// Must reconcile uncertain external effects by `operation_id` so committed effects
    /// are NEVER duplicated across cutover, rollback, or crash.
    NonRetryableReconcile,
    /// User draft payload pinned byte-for-byte across quiesce, cutover, rollback, and fallback.
    ConcurrentDraftProtected,
}

impl RetryClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IdempotentRetryable => "idempotent_retryable",
            Self::NonRetryableReconcile => "non_retryable_reconcile",
            Self::ConcurrentDraftProtected => "concurrent_draft_protected",
        }
    }
}

/// Fail-closed live evolution schema, authority, fencing, and reconciliation errors (`#340`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LiveEvolutionError {
    InvalidServiceSpec {
        reason: String,
    },
    ExportExceedsBudget {
        bytes: usize,
        max_bytes: usize,
    },
    StateDigestMismatch,
    ForbiddenAuthorityInStateExport,
    StaleHandleGeneration {
        service: String,
        expected: u64,
        received: u64,
    },
    DuplicateExternalOperation {
        service: String,
        operation_id: String,
    },
    DraftIntegrityViolation {
        draft_id: String,
    },
    JournalIntegrityFailed,
    NoAuthoritativeInstance {
        service: String,
    },
    TrustedPromptBypassBlocked {
        reason: String,
    },
    RebootRequiredForComponent {
        component: EvolutionComponentClass,
    },
}

impl LiveEvolutionError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidServiceSpec { .. } => "live_evolution_invalid_service_spec",
            Self::ExportExceedsBudget { .. } => "live_evolution_export_exceeds_budget",
            Self::StateDigestMismatch => "live_evolution_state_digest_mismatch",
            Self::ForbiddenAuthorityInStateExport => {
                "live_evolution_forbidden_authority_in_state_export"
            }
            Self::StaleHandleGeneration { .. } => "live_evolution_stale_handle_generation",
            Self::DuplicateExternalOperation { .. } => {
                "live_evolution_duplicate_external_operation"
            }
            Self::DraftIntegrityViolation { .. } => "live_evolution_draft_integrity_violation",
            Self::JournalIntegrityFailed => "live_evolution_journal_integrity_failed",
            Self::NoAuthoritativeInstance { .. } => "live_evolution_no_authoritative_instance",
            Self::TrustedPromptBypassBlocked { .. } => {
                "live_evolution_trusted_prompt_bypass_blocked"
            }
            Self::RebootRequiredForComponent { .. } => {
                "live_evolution_reboot_required_for_component"
            }
        }
    }
}
