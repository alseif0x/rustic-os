// SPDX-License-Identifier: Apache-2.0
//! Atomic aggregate capacity reservations across descendants, concurrent requests, and peers,
//! idempotent single-release cancellation, preflight hard-limit verification, and essential
//! service starvation protection (`#301`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::units::{
    AccountingWindow, AlertLevel, AttributionTarget, CurrencyCode, LimitEnforcement,
    OverThresholdPolicy, PowerMeasurementScope, ResourceKind, ResourceLimitSpec,
    TelemetryCapabilities, ThresholdAlert, classify_alert_level, format_minor_currency,
};
use super::{CURRENCY_LEDGER_SCHEMA_VERSION, CurrencyLedgerError};

/// State of a budget pool tracked inside [`CurrencyLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetPool {
    pub scope: String,
    pub parent_scope: Option<String>,
    pub target: AttributionTarget,
    pub resource: ResourceKind,
    pub cap: u64,
    pub currency: Option<CurrencyCode>,
    pub provider_model_key: Option<String>,
    pub enforcement: LimitEnforcement,
    pub hard_required: bool,
    pub per_workload: bool,
    pub window: AccountingWindow,
    pub on_exceed: OverThresholdPolicy,
    pub reserved_active: u64,
    pub settled_used: u64,
    pub uncertain_pending: u64,
    pub paused_for_pressure: bool,
    pub last_alert_level: AlertLevel,
}

impl BudgetPool {
    /// Total committed capacity (`reserved_active + settled_used + uncertain_pending`).
    pub const fn total_committed(&self) -> u64 {
        self.reserved_active
            .saturating_add(self.settled_used)
            .saturating_add(self.uncertain_pending)
    }

    /// Remaining capacity available for new atomic reservations.
    pub const fn available(&self) -> u64 {
        self.cap.saturating_sub(self.total_committed())
    }
}

/// Read-only status summary of a [`BudgetPool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetPoolStatus {
    pub scope: String,
    pub resource: ResourceKind,
    pub enforcement: LimitEnforcement,
    pub cap: u64,
    pub reserved_active: u64,
    pub settled_used: u64,
    pub uncertain_pending: u64,
    pub available: u64,
    pub utilization_pct: u8,
    pub alert_level: AlertLevel,
    pub paused_for_pressure: bool,
}

/// Lifecycle state of an atomic capacity reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationState {
    Active,
    Settled { actual_used: u64, released: u64 },
    Cancelled { released: u64 },
}

/// Immutable-ID ledger record of a single capacity reservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRecord {
    pub id: u64,
    pub idempotency_key: Option<String>,
    pub scope: String,
    pub ancestor_scopes: Vec<String>,
    pub requester: String,
    pub resource: ResourceKind,
    pub reserved_amount: u64,
    pub uncertain_charge: bool,
    pub state: ReservationState,
    pub release_count: u32,
    pub created_monotonic_secs: u64,
    pub created_wall_epoch_secs: i64,
}

/// Atomic reservation request issued by a mission, descendant worker, or peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRequest {
    pub scope: String,
    pub requester: String,
    pub resource: ResourceKind,
    pub amount: u64,
    pub idempotency_key: Option<String>,
    pub uncertain_charge: bool,
}

/// Receipt returned when [`CurrencyLedger::reserve_atomic`] succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationOutcome {
    pub schema: &'static str,
    pub reservation_id: u64,
    pub scope: String,
    pub resource: ResourceKind,
    pub reserved_amount: u64,
    pub remaining_available: u64,
    pub alert_level: AlertLevel,
    pub alerts_emitted: Vec<ThresholdAlert>,
    pub deduplicated_retry: bool,
}

/// Receipt returned when cancelling a reservation (strictly idempotent single release).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseOutcome {
    pub schema: &'static str,
    pub reservation_id: u64,
    pub released_amount: u64,
    pub already_released: bool,
    pub release_count: u32,
    pub remaining_available: u64,
}

/// Receipt returned when settling a reservation against actual observed usage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementOutcome {
    pub schema: &'static str,
    pub reservation_id: u64,
    pub reserved_amount: u64,
    pub actual_used: u64,
    pub unused_released: u64,
    pub overrun_amount: u64,
    pub already_settled: bool,
    pub remaining_available: u64,
}

/// Outcome of racing multiple concurrent requests against a shared cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaceBatchOutcome {
    pub schema: &'static str,
    pub accepted: Vec<ReservationOutcome>,
    pub rejected: Vec<(String, CurrencyLedgerError)>,
    pub cap_never_exceeded: bool,
}

/// Single resource constraint inside a [`PreflightPlanRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightConstraint {
    pub resource: ResourceKind,
    pub cap: u64,
    pub currency: Option<CurrencyCode>,
    pub provider_model_key: Option<String>,
    pub hard_required: bool,
    pub per_workload: bool,
}

/// Multi-constraint plan checked before starting a job (e.g. overnight 07:00 / €2 / 100 W plan).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightPlanRequest {
    pub plan_id: String,
    pub target: AttributionTarget,
    pub deadline_epoch_secs: Option<i64>,
    pub tz_offset_minutes: i16,
    pub constraints: Vec<PreflightConstraint>,
}

/// Assessment of one constraint inside a [`PreflightReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstraintAssessment {
    pub resource: ResourceKind,
    pub requested_cap: u64,
    pub unit: &'static str,
    pub hard_required: bool,
    pub enforcement: LimitEnforcement,
    pub power_scope: Option<PowerMeasurementScope>,
    pub satisfied: bool,
    pub explanation: String,
}

/// Honest preflight evaluation explaining clearly whether execution is allowed, blocked,
/// or requires a revised plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightReport {
    pub schema: &'static str,
    pub plan_id: String,
    pub execution_allowed: bool,
    pub execution_blocked: bool,
    pub requires_revised_plan: bool,
    pub assessments: Vec<ConstraintAssessment>,
    pub unenforceable_hard_limits: Vec<ResourceKind>,
    pub revised_plan_options: Vec<String>,
    pub explanation: String,
}

/// Pure `#![no_std]` atomic computational currency ledger (`#301`).
#[derive(Clone, Debug)]
pub struct CurrencyLedger {
    pub(crate) capabilities: TelemetryCapabilities,
    pub(crate) pools: BTreeMap<(String, ResourceKind), BudgetPool>,
    pub(crate) reservations: BTreeMap<u64, ReservationRecord>,
    pub(crate) idempotency_index: BTreeMap<(String, ResourceKind, String), u64>,
    pub(crate) alerts: Vec<ThresholdAlert>,
    pub(crate) next_reservation_id: u64,
    pub(crate) now_monotonic_secs: u64,
    pub(crate) now_wall_epoch_secs: i64,
    pub(crate) disk_pressure_active: bool,
}

impl CurrencyLedger {
    pub fn new(
        capabilities: TelemetryCapabilities,
        now_monotonic_secs: u64,
        now_wall_epoch_secs: i64,
    ) -> Self {
        Self {
            capabilities,
            pools: BTreeMap::new(),
            reservations: BTreeMap::new(),
            idempotency_index: BTreeMap::new(),
            alerts: Vec::new(),
            next_reservation_id: 1,
            now_monotonic_secs,
            now_wall_epoch_secs,
            disk_pressure_active: false,
        }
    }

    pub const fn capabilities(&self) -> &TelemetryCapabilities {
        &self.capabilities
    }

    pub fn capabilities_mut(&mut self) -> &mut TelemetryCapabilities {
        &mut self.capabilities
    }

    pub fn alerts(&self) -> &[ThresholdAlert] {
        &self.alerts
    }

    pub fn reservation(&self, id: u64) -> Option<&ReservationRecord> {
        self.reservations.get(&id)
    }

    pub fn pool_status(&self, scope: &str, resource: ResourceKind) -> Option<BudgetPoolStatus> {
        let pool = self.pools.get(&(String::from(scope), resource))?;
        let committed = pool.total_committed();
        let (utilization_pct, alert_level) = classify_alert_level(committed, pool.cap);
        Some(BudgetPoolStatus {
            scope: pool.scope.clone(),
            resource: pool.resource,
            enforcement: pool.enforcement,
            cap: pool.cap,
            reserved_active: pool.reserved_active,
            settled_used: pool.settled_used,
            uncertain_pending: pool.uncertain_pending,
            available: pool.available(),
            utilization_pct,
            alert_level,
            paused_for_pressure: pool.paused_for_pressure,
        })
    }

    /// Registers a per-app, per-mission, or aggregate budget pool.
    ///
    /// Fails closed when:
    /// - A required hard limit (`hard_required == true`) has [`LimitEnforcement::Estimated`]
    ///   or [`LimitEnforcement::Unavailable`] (`HardLimitUnenforceable`).
    /// - A rule attempts to starve or stop an [`AttributionTarget::EssentialSystem`] service.
    pub fn register_budget(&mut self, spec: ResourceLimitSpec) -> Result<(), CurrencyLedgerError> {
        if spec.scope.trim().is_empty() {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "budget scope must not be empty",
            )));
        }
        if spec.target.is_essential()
            && (spec.cap == 0 || spec.on_exceed != OverThresholdPolicy::AlertOnly)
        {
            return Err(CurrencyLedgerError::EssentialServiceStarvationBlocked {
                target: spec.target.label(),
                reason: String::from(
                    "Essential services and human input are unconditionally protected from throttling, pausing, or zero-cap starvation.",
                ),
            });
        }
        if spec.resource == ResourceKind::ProviderFeeMinor && spec.currency.is_none() {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "ProviderFeeMinor budget requires an ISO CurrencyCode",
            )));
        }
        let key = (spec.scope.clone(), spec.resource);
        if self.pools.contains_key(&key) {
            return Err(CurrencyLedgerError::DuplicateBudget {
                scope: spec.scope,
                resource: spec.resource,
            });
        }
        if let Some(parent) = &spec.parent_scope
            && !self.pools.contains_key(&(parent.clone(), spec.resource))
        {
            return Err(CurrencyLedgerError::UnknownBudget {
                scope: parent.clone(),
                resource: spec.resource,
            });
        }

        let enforcement = self.capabilities.classify_enforcement(
            spec.resource,
            spec.per_workload,
            spec.provider_model_key.as_deref(),
        );
        if spec.hard_required && !enforcement.satisfies_hard_limit() {
            return Err(self.build_unenforceable_error(
                spec.resource,
                enforcement,
                spec.cap,
                spec.per_workload,
                spec.provider_model_key.as_deref(),
            ));
        }

        self.pools.insert(
            key,
            BudgetPool {
                scope: spec.scope,
                parent_scope: spec.parent_scope,
                target: spec.target,
                resource: spec.resource,
                cap: spec.cap,
                currency: spec.currency,
                provider_model_key: spec.provider_model_key,
                enforcement,
                hard_required: spec.hard_required,
                per_workload: spec.per_workload,
                window: spec.window,
                on_exceed: spec.on_exceed,
                reserved_active: 0,
                settled_used: 0,
                uncertain_pending: 0,
                paused_for_pressure: false,
                last_alert_level: AlertLevel::Normal,
            },
        );
        Ok(())
    }

    /// Evaluates a multi-constraint plan upfront (such as an overnight job with a 07:00 deadline,
    /// €2.00 API cap, and required 100 W power ceiling) before executing anything.
    pub fn preflight_plan(&self, plan: &PreflightPlanRequest) -> PreflightReport {
        let mut assessments = Vec::new();
        let mut unenforceable = Vec::new();
        let mut revisions = Vec::new();

        if let Some(deadline) = plan.deadline_epoch_secs
            && self.now_wall_epoch_secs >= deadline
        {
            revisions.push(String::from(
                "Extend deadline_epoch_secs to a future local time before starting the job.",
            ));
        }

        for c in &plan.constraints {
            let enforcement = self.capabilities.classify_enforcement(
                c.resource,
                c.per_workload,
                c.provider_model_key.as_deref(),
            );
            let power_scope = if c.resource == ResourceKind::PowerWatts {
                Some(self.capabilities.power_scope(c.per_workload))
            } else {
                None
            };
            let satisfied = !c.hard_required || enforcement.satisfies_hard_limit();
            let cap_label = match (c.resource, &c.currency) {
                (ResourceKind::ProviderFeeMinor, Some(cur)) => format_minor_currency(cur, c.cap),
                _ => format!("{} {}", c.cap, c.resource.unit_str()),
            };

            let detail = if satisfied {
                format!(
                    "{} cap ({cap_label}) classified as {}; safe to enforce.",
                    c.resource.as_str(),
                    enforcement.as_str()
                )
            } else {
                unenforceable.push(c.resource);
                let rev = if c.resource == ResourceKind::PowerWatts {
                    format!(
                        "Remove hard 100%/strict requirement on {} ({cap_label}) or run on hardware exposing verified RAPL/ACPI power capping (current scope: {}).",
                        c.resource.as_str(),
                        power_scope
                            .map(PowerMeasurementScope::as_str)
                            .unwrap_or("unavailable")
                    )
                } else if c.resource == ResourceKind::ProviderFeeMinor {
                    format!(
                        "Register explicit provider pricing for {:?} before enforcing hard fee cap ({cap_label}).",
                        c.provider_model_key
                    )
                } else {
                    format!(
                        "Downgrade {} ({cap_label}) from hard_required to advisory monitoring or supply telemetry.",
                        c.resource.as_str()
                    )
                };
                revisions.push(rev);
                format!(
                    "BLOCKED: required hard limit {} ({cap_label}) is {} and cannot be enforced safely.",
                    c.resource.as_str(),
                    enforcement.as_str()
                )
            };

            assessments.push(ConstraintAssessment {
                resource: c.resource,
                requested_cap: c.cap,
                unit: c.resource.unit_str(),
                hard_required: c.hard_required,
                enforcement,
                power_scope,
                satisfied,
                explanation: detail,
            });
        }

        let deadline_missed = plan
            .deadline_epoch_secs
            .is_some_and(|d| self.now_wall_epoch_secs >= d);
        let blocked = !unenforceable.is_empty() || deadline_missed;
        let explanation = if blocked {
            let names: Vec<&str> = unenforceable.iter().map(|r| r.as_str()).collect();
            format!(
                "Execution of '{}' is BLOCKED and requires a revised plan: unenforceable hard limit(s) [{}]{}.",
                plan.plan_id,
                names.join(", "),
                if deadline_missed {
                    " and deadline already elapsed"
                } else {
                    ""
                }
            )
        } else {
            format!(
                "Execution of '{}' allowed: all required hard constraints are enforceable within current capabilities.",
                plan.plan_id
            )
        };

        PreflightReport {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            plan_id: plan.plan_id.clone(),
            execution_allowed: !blocked,
            execution_blocked: blocked,
            requires_revised_plan: blocked,
            assessments,
            unenforceable_hard_limits: unenforceable,
            revised_plan_options: revisions,
            explanation,
        }
    }

    /// Atomically reserves capacity across `req.scope` and every ancestor pool in its hierarchy.
    ///
    /// - Retries carrying an already-recorded `idempotency_key` return the existing reservation
    ///   without double-charging.
    /// - If ANY pool in the chain lacks capacity, zero pools are mutated and `CapExceeded` is returned.
    pub fn reserve_atomic(
        &mut self,
        req: &ReservationRequest,
    ) -> Result<ReservationOutcome, CurrencyLedgerError> {
        if req.amount == 0 {
            return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                "reservation amount must be > 0",
            )));
        }

        // Deduplicate retries using idempotency key.
        if let Some(key) = &req.idempotency_key
            && let Some(&existing_id) =
                self.idempotency_index
                    .get(&(req.scope.clone(), req.resource, key.clone()))
            && let Some(rec) = self.reservations.get(&existing_id)
        {
            let pool = self
                .pools
                .get(&(req.scope.clone(), req.resource))
                .ok_or_else(|| CurrencyLedgerError::UnknownBudget {
                    scope: req.scope.clone(),
                    resource: req.resource,
                })?;
            let (_, alert_level) = classify_alert_level(pool.total_committed(), pool.cap);
            return Ok(ReservationOutcome {
                schema: CURRENCY_LEDGER_SCHEMA_VERSION,
                reservation_id: existing_id,
                scope: rec.scope.clone(),
                resource: rec.resource,
                reserved_amount: rec.reserved_amount,
                remaining_available: pool.available(),
                alert_level,
                alerts_emitted: Vec::new(),
                deduplicated_retry: true,
            });
        }

        // Build full ancestor chain (leaf -> root) and validate ALL pools before mutating any.
        let chain = self.collect_ancestor_chain(&req.scope, req.resource)?;
        for scope in &chain {
            let pool = self
                .pools
                .get(&(scope.clone(), req.resource))
                .ok_or_else(|| CurrencyLedgerError::UnknownBudget {
                    scope: scope.clone(),
                    resource: req.resource,
                })?;
            if pool.hard_required && !pool.enforcement.satisfies_hard_limit() {
                return Err(self.build_unenforceable_error(
                    pool.resource,
                    pool.enforcement,
                    pool.cap,
                    pool.per_workload,
                    pool.provider_model_key.as_deref(),
                ));
            }
            if pool.paused_for_pressure && !pool.target.is_essential() {
                return Err(CurrencyLedgerError::DiskPressureBlocked {
                    scope: pool.scope.clone(),
                    free_bytes: 0,
                    min_required_bytes: req.amount,
                });
            }
            if let Some(deadline) = pool.window.deadline_epoch_secs()
                && self.now_wall_epoch_secs >= deadline
                && !pool.target.is_essential()
            {
                return Err(CurrencyLedgerError::DeadlineMissed {
                    scope: pool.scope.clone(),
                    deadline_epoch_secs: deadline,
                    observed_epoch_secs: self.now_wall_epoch_secs,
                    reason: String::from("window deadline elapsed before reservation"),
                });
            }
            if !pool.target.is_essential() && req.amount > pool.available() {
                return Err(CurrencyLedgerError::CapExceeded {
                    scope: pool.scope.clone(),
                    resource: pool.resource,
                    requested: req.amount,
                    available: pool.available(),
                    cap: pool.cap,
                });
            }
        }

        // All checks passed -> apply atomic debit across every scope in the chain.
        let mut emitted = Vec::new();
        for scope in &chain {
            if let Some(pool) = self.pools.get_mut(&(scope.clone(), req.resource)) {
                if req.uncertain_charge {
                    pool.uncertain_pending = pool.uncertain_pending.saturating_add(req.amount);
                } else {
                    pool.reserved_active = pool.reserved_active.saturating_add(req.amount);
                }
                let committed = pool.total_committed();
                let (pct, level) = classify_alert_level(committed, pool.cap);
                if level > pool.last_alert_level {
                    pool.last_alert_level = level;
                    let alert = ThresholdAlert {
                        scope: pool.scope.clone(),
                        resource: pool.resource,
                        level,
                        utilization_pct: pct,
                        used_plus_reserved: committed,
                        cap: pool.cap,
                        on_exceed: pool.on_exceed,
                        message: format!(
                            "Scope '{}' reached {}% ({}/{}) on {}; policy: {}",
                            pool.scope,
                            pct,
                            committed,
                            pool.cap,
                            pool.resource.as_str(),
                            pool.on_exceed.as_str()
                        ),
                    };
                    self.alerts.push(alert.clone());
                    emitted.push(alert);
                }
            }
        }

        let reservation_id = self.next_reservation_id;
        self.next_reservation_id = self.next_reservation_id.saturating_add(1);
        if let Some(key) = &req.idempotency_key {
            self.idempotency_index.insert(
                (req.scope.clone(), req.resource, key.clone()),
                reservation_id,
            );
        }

        let record = ReservationRecord {
            id: reservation_id,
            idempotency_key: req.idempotency_key.clone(),
            scope: req.scope.clone(),
            ancestor_scopes: chain,
            requester: req.requester.clone(),
            resource: req.resource,
            reserved_amount: req.amount,
            uncertain_charge: req.uncertain_charge,
            state: ReservationState::Active,
            release_count: 0,
            created_monotonic_secs: self.now_monotonic_secs,
            created_wall_epoch_secs: self.now_wall_epoch_secs,
        };
        self.reservations.insert(reservation_id, record);

        let leaf = self
            .pools
            .get(&(req.scope.clone(), req.resource))
            .expect("leaf pool verified above");
        let (_, alert_level) = classify_alert_level(leaf.total_committed(), leaf.cap);

        Ok(ReservationOutcome {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            reservation_id,
            scope: req.scope.clone(),
            resource: req.resource,
            reserved_amount: req.amount,
            remaining_available: leaf.available(),
            alert_level,
            alerts_emitted: emitted,
            deduplicated_retry: false,
        })
    }

    /// Processes a batch of racing concurrent requests atomically against shared caps,
    /// guaranteeing every non-essential pool maintains `total_committed <= cap`.
    pub fn race_concurrent_requests(
        &mut self,
        requests: &[ReservationRequest],
    ) -> RaceBatchOutcome {
        let mut accepted = Vec::new();
        let mut rejected = Vec::new();
        for req in requests {
            match self.reserve_atomic(req) {
                Ok(out) => accepted.push(out),
                Err(err) => rejected.push((req.requester.clone(), err)),
            }
        }
        let cap_never_exceeded = self
            .pools
            .values()
            .filter(|p| !p.target.is_essential())
            .all(|p| p.total_committed() <= p.cap);
        RaceBatchOutcome {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            accepted,
            rejected,
            cap_never_exceeded,
        }
    }

    /// Cancels an active reservation and releases its unused capacity **strictly once**.
    /// Repeated cancellation calls are idempotent (`released_amount == 0`, `already_released == true`).
    pub fn cancel_reservation(
        &mut self,
        reservation_id: u64,
    ) -> Result<ReleaseOutcome, CurrencyLedgerError> {
        let rec = self
            .reservations
            .get_mut(&reservation_id)
            .ok_or(CurrencyLedgerError::UnknownReservation(reservation_id))?;

        if rec.state != ReservationState::Active {
            let scope = rec.scope.clone();
            let resource = rec.resource;
            let release_count = rec.release_count;
            let remaining = self
                .pools
                .get(&(scope, resource))
                .map_or(0, BudgetPool::available);
            return Ok(ReleaseOutcome {
                schema: CURRENCY_LEDGER_SCHEMA_VERSION,
                reservation_id,
                released_amount: 0,
                already_released: true,
                release_count,
                remaining_available: remaining,
            });
        }

        let amount = rec.reserved_amount;
        let uncertain = rec.uncertain_charge;
        let resource = rec.resource;
        let leaf_scope = rec.scope.clone();
        let chain = rec.ancestor_scopes.clone();
        rec.state = ReservationState::Cancelled { released: amount };
        rec.release_count = rec.release_count.saturating_add(1);
        let release_count = rec.release_count;

        for scope in &chain {
            if let Some(pool) = self.pools.get_mut(&(scope.clone(), resource)) {
                if uncertain {
                    pool.uncertain_pending = pool.uncertain_pending.saturating_sub(amount);
                } else {
                    pool.reserved_active = pool.reserved_active.saturating_sub(amount);
                }
            }
        }

        let remaining = self
            .pools
            .get(&(leaf_scope, resource))
            .map_or(0, BudgetPool::available);

        Ok(ReleaseOutcome {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            reservation_id,
            released_amount: amount,
            already_released: false,
            release_count,
            remaining_available: remaining,
        })
    }

    /// Settles an active reservation with actual observed usage (including delayed reports),
    /// releasing any unused remainder exactly once.
    pub fn settle_reservation(
        &mut self,
        reservation_id: u64,
        actual_used: u64,
    ) -> Result<SettlementOutcome, CurrencyLedgerError> {
        let rec = self
            .reservations
            .get_mut(&reservation_id)
            .ok_or(CurrencyLedgerError::UnknownReservation(reservation_id))?;

        if rec.state != ReservationState::Active {
            let scope = rec.scope.clone();
            let resource = rec.resource;
            let reserved = rec.reserved_amount;
            let remaining = self
                .pools
                .get(&(scope, resource))
                .map_or(0, BudgetPool::available);
            return Ok(SettlementOutcome {
                schema: CURRENCY_LEDGER_SCHEMA_VERSION,
                reservation_id,
                reserved_amount: reserved,
                actual_used: 0,
                unused_released: 0,
                overrun_amount: 0,
                already_settled: true,
                remaining_available: remaining,
            });
        }

        let reserved = rec.reserved_amount;
        let uncertain = rec.uncertain_charge;
        let resource = rec.resource;
        let leaf_scope = rec.scope.clone();
        let chain = rec.ancestor_scopes.clone();
        let unused_released = reserved.saturating_sub(actual_used);
        let overrun_amount = actual_used.saturating_sub(reserved);

        rec.state = ReservationState::Settled {
            actual_used,
            released: unused_released,
        };
        rec.release_count = rec.release_count.saturating_add(1);

        for scope in &chain {
            if let Some(pool) = self.pools.get_mut(&(scope.clone(), resource)) {
                if uncertain {
                    pool.uncertain_pending = pool.uncertain_pending.saturating_sub(reserved);
                } else {
                    pool.reserved_active = pool.reserved_active.saturating_sub(reserved);
                }
                pool.settled_used = pool.settled_used.saturating_add(actual_used);
            }
        }

        let remaining = self
            .pools
            .get(&(leaf_scope, resource))
            .map_or(0, BudgetPool::available);

        Ok(SettlementOutcome {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            reservation_id,
            reserved_amount: reserved,
            actual_used,
            unused_released,
            overrun_amount,
            already_settled: false,
            remaining_available: remaining,
        })
    }

    /// Blocks any policy call attempting to starve an essential service or human input path.
    pub fn assert_essential_unthrottled(
        &self,
        target: &AttributionTarget,
        requested_policy: OverThresholdPolicy,
    ) -> Result<(), CurrencyLedgerError> {
        if target.is_essential() && requested_policy != OverThresholdPolicy::AlertOnly {
            return Err(CurrencyLedgerError::EssentialServiceStarvationBlocked {
                target: target.label(),
                reason: String::from(
                    "Essential system services and human input cannot be throttled, paused, or stopped by budget limits.",
                ),
            });
        }
        Ok(())
    }

    pub(crate) fn collect_ancestor_chain(
        &self,
        scope: &str,
        resource: ResourceKind,
    ) -> Result<Vec<String>, CurrencyLedgerError> {
        let mut chain = Vec::new();
        let mut current = Some(String::from(scope));
        while let Some(cur) = current {
            if chain.contains(&cur) {
                return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
                    "cyclic parent_scope detected in budget hierarchy",
                )));
            }
            let pool = self.pools.get(&(cur.clone(), resource)).ok_or_else(|| {
                CurrencyLedgerError::UnknownBudget {
                    scope: cur.clone(),
                    resource,
                }
            })?;
            chain.push(cur);
            current = pool.parent_scope.clone();
        }
        Ok(chain)
    }

    fn build_unenforceable_error(
        &self,
        resource: ResourceKind,
        enforcement: LimitEnforcement,
        limit_value: u64,
        per_workload: bool,
        provider_model_key: Option<&str>,
    ) -> CurrencyLedgerError {
        let mut revisions = vec![format!(
            "Revise plan to mark {} limit ({} {}) as advisory (hard_required=false).",
            resource.as_str(),
            limit_value,
            resource.unit_str()
        )];
        if resource == ResourceKind::PowerWatts {
            revisions.push(format!(
                "Run on hardware with verified RAPL/ACPI power capping (per_workload={per_workload}, current power scope={}).",
                self.capabilities.power_scope(per_workload).as_str()
            ));
        } else if resource == ResourceKind::ProviderFeeMinor {
            revisions.push(format!(
                "Configure explicit provider fee quote for {:?} before enforcing hard spend cap.",
                provider_model_key
            ));
        }
        CurrencyLedgerError::HardLimitUnenforceable {
            resource,
            enforcement,
            limit_value,
            unit: resource.unit_str(),
            reason: format!(
                "Required hard limit for {} ({} {}) has enforcement '{}' and cannot be guaranteed.",
                resource.as_str(),
                limit_value,
                resource.unit_str(),
                enforcement.as_str()
            ),
            suggested_revisions: revisions,
        }
    }
}
