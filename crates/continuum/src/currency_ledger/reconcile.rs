// SPDX-License-Identifier: Apache-2.0
//! Reconciliation for shared models, uncertain & delayed charges, retries/restarts,
//! worker disconnects, wall-clock jumps, suspend across deadlines, disk pressure,
//! and observed-vs-attributed measurement error bounds (`#301`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::reservations::{CurrencyLedger, ReservationState, SettlementOutcome};
use super::units::{LimitEnforcement, OverThresholdPolicy, ResourceKind};
use super::{CURRENCY_LEDGER_SCHEMA_VERSION, CurrencyLedgerError};

/// Per-consumer share of a shared model's observed resource or provider cost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedModelShare {
    pub scope: String,
    pub weight: u64,
    pub attributed_amount: u64,
}

/// Exact sum-preserving attribution of a shared model across concurrent missions/apps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedModelAttributionReport {
    pub schema: &'static str,
    pub model_id: String,
    pub resource: ResourceKind,
    pub observed_total: u64,
    pub attributed_sum: u64,
    pub shares: Vec<SharedModelShare>,
}

/// Deterministically splits a shared model's `observed_total` across consumers by weight
/// using largest-remainder integer rounding so `sum(shares) == observed_total` (zero drift).
pub fn attribute_shared_model_cost(
    model_id: &str,
    resource: ResourceKind,
    observed_total: u64,
    weights: &[(String, u64)],
) -> Result<SharedModelAttributionReport, CurrencyLedgerError> {
    if weights.is_empty() {
        return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
            "shared model attribution requires at least one consumer weight",
        )));
    }
    let total_weight: u64 = weights
        .iter()
        .fold(0u64, |acc, (_, w)| acc.saturating_add(*w));
    if total_weight == 0 {
        return Err(CurrencyLedgerError::InvalidConfiguration(String::from(
            "sum of consumer weights must be > 0",
        )));
    }

    let mut shares = Vec::with_capacity(weights.len());
    let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(weights.len());
    let mut allocated = 0u64;

    for (idx, (scope, weight)) in weights.iter().enumerate() {
        let num = u128::from(observed_total) * u128::from(*weight);
        let den = u128::from(total_weight);
        let base = (num / den) as u64;
        let rem = num % den;
        allocated = allocated.saturating_add(base);
        shares.push(SharedModelShare {
            scope: scope.clone(),
            weight: *weight,
            attributed_amount: base,
        });
        remainders.push((idx, rem));
    }

    let mut leftover = observed_total.saturating_sub(allocated);
    remainders.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (idx, _) in remainders {
        if leftover == 0 {
            break;
        }
        shares[idx].attributed_amount = shares[idx].attributed_amount.saturating_add(1);
        allocated = allocated.saturating_add(1);
        leftover = leftover.saturating_sub(1);
    }

    Ok(SharedModelAttributionReport {
        schema: CURRENCY_LEDGER_SCHEMA_VERSION,
        model_id: String::from(model_id),
        resource,
        observed_total,
        attributed_sum: allocated,
        shares,
    })
}

/// Outcome of reconciling a delayed provider/telemetry usage report against an uncertain hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelayedUsageOutcome {
    pub schema: &'static str,
    pub settlement: SettlementOutcome,
    pub provider_report_lag_secs: u64,
    pub conservative_hold_was_sufficient: bool,
}

/// Outcome of reconciling reservations and settled spend after a service/broker restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartReconciliationReport {
    pub schema: &'static str,
    pub settled_from_receipts: usize,
    pub orphaned_cancelled_once: usize,
    pub total_released_orphan_amount: u64,
    pub double_release_count: u32,
}

/// Outcome of reconciling active reservations owned by a disconnected worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerDisconnectReport {
    pub schema: &'static str,
    pub worker_id: String,
    pub reconciled_reservations: Vec<u64>,
    pub partial_settled_total: u64,
    pub unused_released_total: u64,
}

/// Outcome of advancing monotonic & wall clocks, detecting jumps, window resets, and missed deadlines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockAndDeadlineReport {
    pub schema: &'static str,
    pub monotonic_delta_secs: u64,
    pub wall_delta_secs: i64,
    pub wall_clock_jump_detected: bool,
    pub backward_clock_jump_ignored_for_reset: bool,
    pub windows_reset: Vec<String>,
    pub suspend_crossed_deadlines: Vec<(String, OverThresholdPolicy)>,
}

/// Outcome of reconciling disk pressure against storage-writing budget pools.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskPressureReconcileReport {
    pub schema: &'static str,
    pub free_storage_bytes: u64,
    pub min_reserve_bytes: u64,
    pub pressure_active: bool,
    pub paused_scopes: Vec<String>,
    pub essential_services_protected: bool,
}

/// Observed-vs-attributed measurement error bound report with explicit telemetry honesty flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeasurementErrorReport {
    pub schema: &'static str,
    pub resource: ResourceKind,
    pub enforcement: LimitEnforcement,
    pub observed_total: u64,
    pub attributed_sum: u64,
    pub unattributed_residual: u64,
    pub max_error_bound_pct: u8,
    pub telemetry_backed: bool,
    /// Non-negotiable `#301` invariant: never claim physical power or SSD precision without telemetry.
    pub no_physical_power_or_ssd_precision_without_telemetry: bool,
    pub explanation: String,
}

impl CurrencyLedger {
    /// Reconciles a delayed usage report (e.g. remote API billing callback) against a previously
    /// held uncertain reservation.
    pub fn reconcile_delayed_usage_report(
        &mut self,
        reservation_id: u64,
        actual_used: u64,
        report_received_monotonic_secs: u64,
    ) -> Result<DelayedUsageOutcome, CurrencyLedgerError> {
        let created_mono = self
            .reservations
            .get(&reservation_id)
            .ok_or(CurrencyLedgerError::UnknownReservation(reservation_id))?
            .created_monotonic_secs;
        let lag = report_received_monotonic_secs.saturating_sub(created_mono);
        let settlement = self.settle_reservation(reservation_id, actual_used)?;
        Ok(DelayedUsageOutcome {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            conservative_hold_was_sufficient: settlement.overrun_amount == 0,
            settlement,
            provider_report_lag_secs: lag,
        })
    }

    /// Reconciles active reservations across a restart:
    /// - Reservations present in `completed_receipts` (`reservation_id -> actual_used`) are settled once.
    /// - Remaining orphaned `Active` reservations are cancelled exactly once (releasing unused capacity).
    pub fn reconcile_after_restart(
        &mut self,
        completed_receipts: &BTreeMap<u64, u64>,
    ) -> Result<RestartReconciliationReport, CurrencyLedgerError> {
        let active_ids: Vec<u64> = self
            .reservations
            .values()
            .filter(|r| r.state == ReservationState::Active)
            .map(|r| r.id)
            .collect();

        let mut settled_from_receipts = 0usize;
        let mut orphaned_cancelled_once = 0usize;
        let mut total_released_orphan_amount = 0u64;

        for id in active_ids {
            if let Some(&actual) = completed_receipts.get(&id) {
                let out = self.settle_reservation(id, actual)?;
                if !out.already_settled {
                    settled_from_receipts += 1;
                }
            } else {
                let out = self.cancel_reservation(id)?;
                if !out.already_released {
                    orphaned_cancelled_once += 1;
                    total_released_orphan_amount =
                        total_released_orphan_amount.saturating_add(out.released_amount);
                }
            }
        }

        let double_release_count = self
            .reservations
            .values()
            .filter(|r| r.release_count > 1)
            .count() as u32;

        Ok(RestartReconciliationReport {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            settled_from_receipts,
            orphaned_cancelled_once,
            total_released_orphan_amount,
            double_release_count,
        })
    }

    /// Reconciles all active reservations held by a disconnected worker (`worker_id`),
    /// settling observed partial usage (if any) and releasing the remainder exactly once.
    pub fn reconcile_worker_disconnect(
        &mut self,
        worker_id: &str,
        partial_usage_by_reservation: &BTreeMap<u64, u64>,
    ) -> Result<WorkerDisconnectReport, CurrencyLedgerError> {
        let ids: Vec<u64> = self
            .reservations
            .values()
            .filter(|r| r.state == ReservationState::Active && r.requester == worker_id)
            .map(|r| r.id)
            .collect();

        let mut partial_settled_total = 0u64;
        let mut unused_released_total = 0u64;

        for &id in &ids {
            if let Some(&partial) = partial_usage_by_reservation.get(&id) {
                let out = self.settle_reservation(id, partial)?;
                partial_settled_total = partial_settled_total.saturating_add(out.actual_used);
                unused_released_total = unused_released_total.saturating_add(out.unused_released);
            } else {
                let out = self.cancel_reservation(id)?;
                unused_released_total = unused_released_total.saturating_add(out.released_amount);
            }
        }

        Ok(WorkerDisconnectReport {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            worker_id: String::from(worker_id),
            reconciled_reservations: ids,
            partial_settled_total,
            unused_released_total,
        })
    }

    /// Advances monotonic and wall clocks, detecting wall-clock jumps, preventing spurious resets
    /// on backward jumps, applying legitimate periodic window resets, and catching suspend across
    /// one-shot deadlines (e.g. sleeping past an overnight `07:00` job deadline).
    pub fn advance_clocks_and_reconcile(
        &mut self,
        new_monotonic_secs: u64,
        new_wall_epoch_secs: i64,
        expected_suspend_secs: u64,
    ) -> ClockAndDeadlineReport {
        let mono_delta = new_monotonic_secs.saturating_sub(self.now_monotonic_secs);
        let wall_delta = new_wall_epoch_secs.saturating_sub(self.now_wall_epoch_secs);
        let expected_wall = (mono_delta as i64).saturating_add(expected_suspend_secs as i64);
        let drift = wall_delta.saturating_sub(expected_wall).unsigned_abs();

        // Drift > 5 seconds beyond monotonic elapsed + known suspend indicates a wall-clock jump.
        let wall_clock_jump_detected = drift > 5 || wall_delta < 0;
        let backward_jump = wall_delta < 0;

        let mut windows_reset = Vec::new();
        let mut suspend_crossed_deadlines = Vec::new();

        for pool in self.pools.values_mut() {
            if let Some(deadline) = pool.window.deadline_epoch_secs()
                && self.now_wall_epoch_secs < deadline
                && new_wall_epoch_secs >= deadline
                && !pool.target.is_essential()
            {
                let action = match pool.on_exceed {
                    OverThresholdPolicy::AlertOnly => OverThresholdPolicy::CheckpointAndPause,
                    other => other,
                };
                suspend_crossed_deadlines.push((pool.scope.clone(), action));
            }
            if !backward_jump && pool.window.should_reset(new_wall_epoch_secs) {
                pool.settled_used = 0;
                pool.window.window_start_epoch_secs = new_wall_epoch_secs;
                pool.window.reset_count = pool.window.reset_count.saturating_add(1);
                pool.last_alert_level = super::units::AlertLevel::Normal;
                windows_reset.push(format!("{}:{}", pool.scope, pool.resource.as_str()));
            }
        }

        self.now_monotonic_secs = new_monotonic_secs.max(self.now_monotonic_secs);
        self.now_wall_epoch_secs = new_wall_epoch_secs;

        ClockAndDeadlineReport {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            monotonic_delta_secs: mono_delta,
            wall_delta_secs: wall_delta,
            wall_clock_jump_detected,
            backward_clock_jump_ignored_for_reset: backward_jump,
            windows_reset,
            suspend_crossed_deadlines,
        }
    }

    /// Reconciles storage disk pressure against storage-writing budget pools: pauses non-essential
    /// storage scopes cleanly while leaving essential system services completely protected.
    pub fn reconcile_disk_pressure(
        &mut self,
        free_storage_bytes: u64,
        min_reserve_bytes: u64,
    ) -> DiskPressureReconcileReport {
        let pressure_active = free_storage_bytes < min_reserve_bytes;
        self.disk_pressure_active = pressure_active;
        let mut paused_scopes = Vec::new();
        for pool in self.pools.values_mut() {
            if matches!(
                pool.resource,
                ResourceKind::StorageBytes | ResourceKind::SsdWriteBytes
            ) && !pool.target.is_essential()
            {
                pool.paused_for_pressure = pressure_active;
                if pressure_active {
                    paused_scopes.push(pool.scope.clone());
                }
            }
        }
        DiskPressureReconcileReport {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            free_storage_bytes,
            min_reserve_bytes,
            pressure_active,
            paused_scopes,
            essential_services_protected: true,
        }
    }

    /// Evaluates observed-vs-attributed measurement error bounds with strict telemetry honesty:
    /// refuses to claim physical power or SSD write precision when hardware telemetry is absent.
    pub fn evaluate_measurement_error_bounds(
        &self,
        resource: ResourceKind,
        per_workload: bool,
        observed_total: u64,
        attributed_sum: u64,
    ) -> MeasurementErrorReport {
        let enforcement = self
            .capabilities
            .classify_enforcement(resource, per_workload, None);
        let residual = observed_total.abs_diff(attributed_sum);
        let telemetry_backed = match resource {
            ResourceKind::PowerWatts | ResourceKind::EnergyMillijoules => {
                self.capabilities.has_machine_power_telemetry && !per_workload
            }
            ResourceKind::SsdWriteBytes => self.capabilities.has_ssd_smart_write_telemetry,
            ResourceKind::VramBytes => self.capabilities.has_vram_accounting,
            _ => true,
        };
        let base_err_pct = residual
            .saturating_mul(100)
            .checked_div(observed_total)
            .map_or(if residual == 0 { 0 } else { 100 }, |v| v.min(100) as u8);
        // Without physical telemetry, explicitly declare wide uncertainty instead of fake precision.
        let max_error_bound_pct = if !telemetry_backed {
            base_err_pct.max(35)
        } else {
            base_err_pct
        };
        let explanation = if !telemetry_backed {
            format!(
                "{} lacks direct physical telemetry (enforcement: {}); reported bound >= {}% and physical power/SSD precision is NOT claimed.",
                resource.as_str(),
                enforcement.as_str(),
                max_error_bound_pct
            )
        } else {
            format!(
                "{} telemetry-backed comparison: observed={}, attributed={}, residual={} ({}% bound).",
                resource.as_str(),
                observed_total,
                attributed_sum,
                residual,
                max_error_bound_pct
            )
        };
        MeasurementErrorReport {
            schema: CURRENCY_LEDGER_SCHEMA_VERSION,
            resource,
            enforcement,
            observed_total,
            attributed_sum,
            unattributed_residual: residual,
            max_error_bound_pct,
            telemetry_backed,
            no_physical_power_or_ssd_precision_without_telemetry: true,
            explanation,
        }
    }
}
