// SPDX-License-Identifier: Apache-2.0
//! Zero-grant reboot recovery, interrupted-transition reconciliation, and stale-worker
//! fencing for [`IntentStore`] (`#352`, `ADR-0002`).

use alloc::string::String;
use alloc::vec::Vec;

use super::store::{IntentRecoveryReport, IntentStore, push_blocker_unique};
use super::{
    AttemptState, IntentError, IntentId, IntentState, PendingTransition, redact_intent_text,
};

impl IntentStore {
    /// Fences stale worker messages from superseded attempts, suspended/terminal intents, or
    /// prior boot generations (`#352` Scenario 2).
    pub fn validate_worker_message(
        &self,
        id: IntentId,
        attempt_id: u64,
        worker_actor: &str,
        worker_boot_generation: u64,
    ) -> Result<(), IntentError> {
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if !matches!(rec.state, IntentState::Running | IntentState::Verifying) {
            return Err(IntentError::StaleWorkerMessage);
        }
        if worker_boot_generation != self.boot_generation {
            return Err(IntentError::StaleWorkerMessage);
        }
        let active = rec
            .linked_attempts
            .iter()
            .rev()
            .find(|a| a.state == AttemptState::Active)
            .ok_or(IntentError::StaleWorkerMessage)?;
        if active.attempt_id != attempt_id
            || active.worker_actor != worker_actor.trim()
            || active.boot_generation != self.boot_generation
        {
            return Err(IntentError::StaleWorkerMessage);
        }
        Ok(())
    }

    /// Records an in-flight transition marker (for crash-recovery testing and atomic commits).
    pub fn mark_pending_transition(
        &mut self,
        id: IntentId,
        to: IntentState,
        reason: &str,
        now_tick: u64,
    ) -> Result<(), IntentError> {
        let rec = self.get_mut(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.state.can_transition(to) {
            return Err(IntentError::InvalidTransition);
        }
        rec.pending_transition = Some(PendingTransition {
            from: rec.state,
            to,
            reason: redact_intent_text(reason),
            started_tick: now_tick,
        });
        rec.updated_tick = now_tick;
        Ok(())
    }

    /// Recovers all intents after a reboot (or lock), reconciling interrupted transitions,
    /// suspending all active intents with `revived_grants == 0`, fencing stale workers via
    /// `boot_generation += 1`, and releasing active leases strictly once.
    pub fn recover_after_reboot(&mut self, now_tick: u64) -> IntentRecoveryReport {
        self.boot_generation = self.boot_generation.saturating_add(1);
        let mut report = IntentRecoveryReport {
            boot_generation: self.boot_generation,
            suspended_intent_ids: Vec::new(),
            reconciled_transition_ids: Vec::new(),
            released_lease_ids: Vec::new(),
            revived_grants: 0,
        };

        let ids: Vec<IntentId> = self.intents.iter().map(|r| r.id).collect();
        for id in ids {
            {
                let rec = self.get_mut(id).expect("exists");
                let mut reconciled = false;
                if let Some(pending) = rec.pending_transition.take() {
                    reconciled = true;
                    match pending.to {
                        IntentState::Cancelled => {
                            rec.state = IntentState::Cancelled;
                            push_blocker_unique(&mut rec.blockers, &pending.reason);
                        }
                        IntentState::Failed => {
                            rec.state = IntentState::Failed;
                            push_blocker_unique(&mut rec.blockers, &pending.reason);
                        }
                        IntentState::Completed if !rec.verified_receipt_ids.is_empty() => {
                            rec.state = IntentState::Completed;
                        }
                        _ => {
                            rec.state = IntentState::Suspended;
                            push_blocker_unique(
                                &mut rec.blockers,
                                "interrupted_transition_reconciled",
                            );
                        }
                    }
                    rec.state_version = rec.state_version.saturating_add(1);
                    rec.updated_tick = now_tick;
                    report.reconciled_transition_ids.push(id);
                }

                if rec.state.is_active() {
                    rec.state = IntentState::Suspended;
                    rec.state_version = rec.state_version.saturating_add(1);
                    rec.updated_tick = now_tick;
                    push_blocker_unique(&mut rec.blockers, "reboot_reauth_required");
                    rec.last_wake_explanation = Some(String::from(
                        "suspended after reboot; zero grants revived; re-authorization required",
                    ));
                    report.suspended_intent_ids.push(id);
                } else if reconciled && rec.state == IntentState::Suspended {
                    report.suspended_intent_ids.push(id);
                }

                for att in &mut rec.linked_attempts {
                    if att.state == AttemptState::Active {
                        att.state = AttemptState::Interrupted;
                        att.ended_tick = Some(now_tick);
                        att.owned_pids.clear();
                    }
                }
            }

            for lease in &mut self.leases {
                if lease.intent_id == id && !lease.released {
                    lease.released = true;
                    lease.release_count = lease.release_count.saturating_add(1);
                    lease.released_tick = Some(now_tick);
                    report.released_lease_ids.push(lease.lease_id);
                }
            }
        }
        report
    }

    /// Suspends all active intents immediately (used by `session.lock` and `agent.stop_all`).
    pub fn suspend_all_active(&mut self, reason: &str, now_tick: u64) -> u64 {
        let clean = redact_intent_text(reason);
        let active_ids: Vec<IntentId> = self
            .intents
            .iter()
            .filter(|r| r.state.is_active())
            .map(|r| r.id)
            .collect();
        self.boot_generation = self.boot_generation.saturating_add(1);
        let mut count = 0u64;
        for id in active_ids {
            if self.pause_intent(id, Some(&clean), now_tick).is_ok() {
                count = count.saturating_add(1);
            }
        }
        count
    }
}
