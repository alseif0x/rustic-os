// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Computational Currency Atomic Reservation Ledger (`#301`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - Unified units, accounting windows, local timezone offsets, reset rules, and attribution
//!   across CPU, RAM, VRAM, network bytes, storage, SSD writes, process count, runtime, power
//!   (watts), energy (mJ), and provider fees (ISO currency + integer minor units).
//! - Strict 3-way limit classification: [`LimitEnforcement::Enforceable`],
//!   [`LimitEnforcement::Estimated`], and [`LimitEnforcement::Unavailable`], explicitly
//!   separating machine-wide power from per-workload estimates and refusing any required hard
//!   limit whose enforcement or safe reservation is unavailable ([`CurrencyLedgerError::HardLimitUnenforceable`]).
//! - Atomic aggregate capacity reservation across descendants, concurrent requests, and peers:
//!   racing requests against a shared cap strictly guarantee `total_committed <= cap`, and
//!   cancellation releases unused capacity **exactly once** (idempotent release).
//! - Comprehensive reconciliation for shared models, uncertain charges, retries, restarts,
//!   delayed usage reports, unknown provider pricing, wall-clock jumps, suspend across a
//!   deadline, disk pressure, worker disconnects, and observed-vs-attributed measurement error
//!   bounds (`no_physical_power_or_ssd_precision_without_telemetry: true`).
//! - Per-app and per-mission threshold alerts (`75%`/`90%`/`100%`), graceful checkpoint-or-stop
//!   policies, and unconditional protection of essential services and human input from starvation.

pub mod reconcile;
pub mod reservations;
pub mod units;

use alloc::string::String;
use alloc::vec::Vec;

pub use reconcile::{
    ClockAndDeadlineReport, DelayedUsageOutcome, DiskPressureReconcileReport,
    MeasurementErrorReport, RestartReconciliationReport, SharedModelAttributionReport,
    SharedModelShare, WorkerDisconnectReport, attribute_shared_model_cost,
};
pub use reservations::{
    BudgetPool, BudgetPoolStatus, ConstraintAssessment, CurrencyLedger, PreflightConstraint,
    PreflightPlanRequest, PreflightReport, RaceBatchOutcome, ReleaseOutcome, ReservationOutcome,
    ReservationRecord, ReservationRequest, ReservationState, SettlementOutcome,
};
pub use units::{
    AccountingWindow, AlertLevel, AttributionTarget, CurrencyCode, LimitEnforcement,
    OverThresholdPolicy, PowerMeasurementScope, ProviderPriceQuote, ResourceKind,
    ResourceLimitSpec, TelemetryCapabilities, ThresholdAlert, WindowResetRule,
    classify_alert_level, format_minor_currency,
};

/// Stable versioned schema identifier for `#301` computational currency ledger reports.
pub const CURRENCY_LEDGER_SCHEMA_VERSION: &str = "continuum-currency-v1";

/// Fail-closed errors returned by [`CurrencyLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurrencyLedgerError {
    InvalidConfiguration(String),
    HardLimitUnenforceable {
        resource: ResourceKind,
        enforcement: LimitEnforcement,
        limit_value: u64,
        unit: &'static str,
        reason: String,
        suggested_revisions: Vec<String>,
    },
    CapExceeded {
        scope: String,
        resource: ResourceKind,
        requested: u64,
        available: u64,
        cap: u64,
    },
    EssentialServiceStarvationBlocked {
        target: String,
        reason: String,
    },
    UnknownBudget {
        scope: String,
        resource: ResourceKind,
    },
    DuplicateBudget {
        scope: String,
        resource: ResourceKind,
    },
    UnknownReservation(u64),
    UnknownProviderPricing {
        provider: String,
        model: String,
    },
    DeadlineMissed {
        scope: String,
        deadline_epoch_secs: i64,
        observed_epoch_secs: i64,
        reason: String,
    },
    DiskPressureBlocked {
        scope: String,
        free_bytes: u64,
        min_required_bytes: u64,
    },
}

impl CurrencyLedgerError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "currency_invalid_configuration",
            Self::HardLimitUnenforceable { .. } => "currency_hard_limit_unenforceable",
            Self::CapExceeded { .. } => "currency_cap_exceeded",
            Self::EssentialServiceStarvationBlocked { .. } => {
                "currency_essential_starvation_blocked"
            }
            Self::UnknownBudget { .. } => "currency_unknown_budget",
            Self::DuplicateBudget { .. } => "currency_duplicate_budget",
            Self::UnknownReservation(_) => "currency_unknown_reservation",
            Self::UnknownProviderPricing { .. } => "currency_unknown_provider_pricing",
            Self::DeadlineMissed { .. } => "currency_deadline_missed",
            Self::DiskPressureBlocked { .. } => "currency_disk_pressure_blocked",
        }
    }
}
