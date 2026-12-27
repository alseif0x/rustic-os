// SPDX-License-Identifier: Apache-2.0
//! Staged agent session stop state machine (`RevokingAccess -> TerminatingRuns -> Stopped`).
//!
//! Enforces `ADR-0002` revocation staging: access is fenced immediately, active missions are
//! suspended without mutating RusticFS branches, and `Stopped` is NEVER reported while any
//! active run remains unconfirmed.

use alloc::vec::Vec;

/// Distinguishable stages of an agent session stop (`ADR-0002`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopStage {
    /// Access grants and pending approvals are being fenced.
    RevokingAccess,
    /// Access is fenced and missions are suspended, awaiting confirmation of active runs.
    TerminatingRuns,
    /// Every stage (access revocation, mission suspension, and run termination) has confirmed.
    Stopped,
}

impl StopStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RevokingAccess => "revoking_access",
            Self::TerminatingRuns => "terminating_runs",
            Self::Stopped => "stopped",
        }
    }
}

/// Per-session staged stop tracker.
///
/// [`StagedStop::is_stopped`] returns `true` ONLY once `access_revoked`,
/// `missions_suspended`, and `pending_run_ids.is_empty()` all hold simultaneously.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedStop {
    pub requested_tick: u64,
    pub stage: StopStage,
    pub access_revoked: bool,
    pub pending_run_ids: Vec<u64>,
    pub missions_suspended: bool,
    pub confirmed_tick: Option<u64>,
}

impl StagedStop {
    /// Starts a staged stop at `requested_tick` with the set of currently active run IDs.
    pub fn begin(requested_tick: u64, pending_run_ids: Vec<u64>) -> Self {
        let mut clean_runs = Vec::new();
        for run_id in pending_run_ids {
            if run_id > 0 && !clean_runs.contains(&run_id) {
                clean_runs.push(run_id);
            }
        }
        Self {
            requested_tick,
            stage: StopStage::RevokingAccess,
            access_revoked: false,
            pending_run_ids: clean_runs,
            missions_suspended: false,
            confirmed_tick: None,
        }
    }

    /// Returns `true` ONLY once access is revoked, missions are suspended, and zero runs remain.
    pub fn is_stopped(&self) -> bool {
        self.access_revoked && self.missions_suspended && self.pending_run_ids.is_empty()
    }

    /// Records completion of stage 1 (all grants revoked, approvals closed, calls blocked).
    pub fn mark_access_revoked(&mut self, tick: u64) {
        self.access_revoked = true;
        self.recompute_stage(tick);
    }

    /// Records completion of stage 2 (all active session missions suspended; branches untouched).
    pub fn mark_missions_suspended(&mut self, tick: u64) {
        self.missions_suspended = true;
        self.recompute_stage(tick);
    }

    /// Records an additional in-flight run ID that must confirm termination before `Stopped`.
    ///
    /// Has no effect once the staged stop has already reached `Stopped`.
    pub fn add_pending_run(&mut self, run_id: u64) {
        if self.stage == StopStage::Stopped || run_id == 0 {
            return;
        }
        if !self.pending_run_ids.contains(&run_id) {
            self.pending_run_ids.push(run_id);
        }
    }

    /// Confirms that `run_id` has terminated. Returns `true` if `run_id` was pending.
    pub fn confirm_run_stopped(&mut self, run_id: u64, tick: u64) -> bool {
        let Some(pos) = self.pending_run_ids.iter().position(|&id| id == run_id) else {
            return false;
        };
        self.pending_run_ids.remove(pos);
        self.recompute_stage(tick);
        true
    }

    fn recompute_stage(&mut self, tick: u64) {
        if self.is_stopped() {
            self.stage = StopStage::Stopped;
            if self.confirmed_tick.is_none() {
                self.confirmed_tick = Some(tick);
            }
        } else if self.access_revoked {
            self.stage = StopStage::TerminatingRuns;
        } else {
            self.stage = StopStage::RevokingAccess;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn staged_stop_completes_immediately_when_zero_runs_pending() {
        let mut stop = StagedStop::begin(100, Vec::new());
        assert_eq!(stop.stage, StopStage::RevokingAccess);
        assert!(!stop.is_stopped());
        assert_eq!(stop.confirmed_tick, None);

        stop.mark_access_revoked(100);
        assert_eq!(stop.stage, StopStage::TerminatingRuns);
        assert!(!stop.is_stopped());

        stop.mark_missions_suspended(100);
        assert_eq!(stop.stage, StopStage::Stopped);
        assert!(stop.is_stopped());
        assert_eq!(stop.confirmed_tick, Some(100));
    }

    #[test]
    fn staged_stop_waits_for_all_pending_runs_before_reporting_stopped() {
        let mut stop = StagedStop::begin(200, vec![0, 42, 42, 99]);
        assert_eq!(stop.pending_run_ids, vec![42, 99]);

        stop.mark_access_revoked(201);
        stop.mark_missions_suspended(201);
        assert_eq!(stop.stage, StopStage::TerminatingRuns);
        assert!(!stop.is_stopped());
        assert_eq!(stop.confirmed_tick, None);

        // Unknown run ID does not change state.
        assert!(!stop.confirm_run_stopped(777, 205));
        assert!(!stop.is_stopped());

        // First run confirmed: still waiting on run 99.
        assert!(stop.confirm_run_stopped(42, 210));
        assert_eq!(stop.stage, StopStage::TerminatingRuns);
        assert!(!stop.is_stopped());
        assert_eq!(stop.confirmed_tick, None);

        // Final run confirmed: transitions cleanly to Stopped with confirmation timestamp.
        assert!(stop.confirm_run_stopped(99, 225));
        assert_eq!(stop.stage, StopStage::Stopped);
        assert!(stop.is_stopped());
        assert_eq!(stop.confirmed_tick, Some(225));

        // Duplicate confirmation is ignored and confirmed_tick never moves backwards.
        assert!(!stop.confirm_run_stopped(99, 300));
        assert_eq!(stop.confirmed_tick, Some(225));
    }

    #[test]
    fn staged_stop_requires_access_revoked_even_when_missions_suspended_first() {
        let mut stop = StagedStop::begin(50, Vec::new());
        stop.mark_missions_suspended(51);
        assert_eq!(stop.stage, StopStage::RevokingAccess);
        assert!(!stop.is_stopped());

        stop.mark_access_revoked(52);
        assert_eq!(stop.stage, StopStage::Stopped);
        assert!(stop.is_stopped());
        assert_eq!(stop.confirmed_tick, Some(52));
    }
}
