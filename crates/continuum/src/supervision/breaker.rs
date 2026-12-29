// SPDX-License-Identifier: Apache-2.0
//! Bounded exponential backoff and sliding-window circuit breaker (`#279`):
//! guarantees zero restart storms once a service exhausts its restart budget.

use alloc::vec::Vec;

use super::ServiceSpec;

/// Outcome produced by [`RestartBreaker::evaluate_restart`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerDecision {
    /// Restart is within budget; caller must wait `backoff_ticks` before activating `new_gen`.
    AllowRestart {
        backoff_ticks: u64,
        ready_tick: u64,
        attempt_in_window: u32,
    },
    /// Restart budget just expired; circuit breaker transitioned to `CircuitOpen`.
    TripCircuitOpen {
        failures_in_window: u32,
        budget_max: u32,
    },
    /// Circuit breaker was already open; restart blocked to prevent a restart storm.
    CircuitAlreadyOpen { blocked_attempts: u64 },
}

/// Computes bounded exponential backoff `min(base * 2^attempt_index, max)` without overflow.
pub const fn compute_backoff_ticks(base: u64, max: u64, attempt_index: u32) -> u64 {
    let shift = if attempt_index > 62 {
        62
    } else {
        attempt_index
    };
    let factor = 1u64 << shift;
    let scaled = base.saturating_mul(factor);
    if scaled > max { max } else { scaled }
}

/// Per-service bounded sliding-window restart budget & circuit breaker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestartBreaker {
    restart_timestamps: Vec<u64>,
    consecutive_failures: u32,
    circuit_open: bool,
    opened_at_tick: Option<u64>,
    total_restarts: u64,
    restarts_blocked_by_breaker: u64,
}

impl RestartBreaker {
    pub const fn new() -> Self {
        Self {
            restart_timestamps: Vec::new(),
            consecutive_failures: 0,
            circuit_open: false,
            opened_at_tick: None,
            total_restarts: 0,
            restarts_blocked_by_breaker: 0,
        }
    }

    /// Evaluates whether a service fault at `now_tick` may restart under `spec`'s budget.
    pub fn evaluate_restart(&mut self, now_tick: u64, spec: &ServiceSpec) -> BreakerDecision {
        if self.circuit_open {
            self.restarts_blocked_by_breaker = self.restarts_blocked_by_breaker.saturating_add(1);
            return BreakerDecision::CircuitAlreadyOpen {
                blocked_attempts: self.restarts_blocked_by_breaker,
            };
        }

        let window_start = now_tick.saturating_sub(spec.restart_window_ticks);
        self.restart_timestamps.retain(|&ts| ts >= window_start);

        let failures_in_window = self.restart_timestamps.len() as u32;
        if failures_in_window >= spec.restart_budget_max {
            self.circuit_open = true;
            self.opened_at_tick = Some(now_tick);
            self.restarts_blocked_by_breaker = self.restarts_blocked_by_breaker.saturating_add(1);
            return BreakerDecision::TripCircuitOpen {
                failures_in_window,
                budget_max: spec.restart_budget_max,
            };
        }

        let backoff_ticks = compute_backoff_ticks(
            spec.backoff_base_ticks,
            spec.backoff_max_ticks,
            failures_in_window,
        );
        self.restart_timestamps.push(now_tick);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.total_restarts = self.total_restarts.saturating_add(1);
        BreakerDecision::AllowRestart {
            backoff_ticks,
            ready_tick: now_tick.saturating_add(backoff_ticks),
            attempt_in_window: failures_in_window + 1,
        }
    }

    /// Records a healthy liveness response; clears consecutive failure streak without
    /// silently closing an already-tripped circuit breaker.
    pub fn record_healthy_probe(&mut self) {
        self.consecutive_failures = 0;
    }

    /// Explicitly resets an open circuit breaker after operator diagnostics/intervention.
    pub fn reset_by_operator(&mut self) {
        self.circuit_open = false;
        self.opened_at_tick = None;
        self.consecutive_failures = 0;
        self.restart_timestamps.clear();
    }

    pub const fn is_open(&self) -> bool {
        self.circuit_open
    }

    pub const fn opened_at_tick(&self) -> Option<u64> {
        self.opened_at_tick
    }

    pub const fn total_restarts(&self) -> u64 {
        self.total_restarts
    }

    pub const fn restarts_blocked(&self) -> u64 {
        self.restarts_blocked_by_breaker
    }

    pub fn restarts_in_window(&self) -> usize {
        self.restart_timestamps.len()
    }
}
