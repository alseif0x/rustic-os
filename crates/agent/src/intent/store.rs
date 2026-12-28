// SPDX-License-Identifier: Apache-2.0
//! In-memory [`IntentStore`], resource/lease isolation, worker fencing, receipt-gated
//! completion, continuation revalidation, and zero-grant reboot recovery (`#352`, `#312`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::is_valid_service_name;

use crate::mission::path_within_scope;
use crate::receipts::{ProofReceipt, ReceiptLedger, ReceiptState};

use super::continuation::independent_step_allowed;
use super::{
    AttemptState, INTENT_SCHEMA_VERSION, IntentAttempt, IntentError, IntentId, IntentLimits,
    IntentRecord, IntentState, MAX_ATTEMPTS_PER_INTENT, MAX_BLOCKERS_PER_INTENT,
    MAX_INTENT_IDEMPOTENCY_KEYS, MAX_INTENT_TIME_LIMIT_MS, MAX_LINKED_MISSIONS,
    MAX_RETAINED_INTENTS, MAX_SCOPES_PER_INTENT, MAX_SUCCESS_CHECKS, NewIntentParams, ServiceLease,
    redact_intent_text, validate_clean_text, validate_scope_reference,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdempotencyRecord {
    pub(crate) owner: String,
    pub(crate) key: u64,
    pub(crate) fingerprint: u64,
    pub(crate) intent_id: IntentId,
}

/// Outcome of [`IntentStore::create_intent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateIntentOutcome {
    pub intent: IntentRecord,
    pub deduplicated: bool,
}

/// Outcome of [`IntentStore::pause_intent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PauseIntentOutcome {
    pub intent_id: IntentId,
    pub state: IntentState,
    pub released_leases: u64,
    pub released_charge_minor: u64,
    pub stopped_pids: Vec<u64>,
    pub state_version: u64,
}

/// Outcome of [`IntentStore::cancel_intent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelIntentOutcome {
    pub intent_id: IntentId,
    pub state: IntentState,
    pub released_leases: u64,
    pub released_charge_minor: u64,
    pub stopped_pids: Vec<u64>,
    pub state_version: u64,
}

/// Outcome of [`IntentStore::resume_intent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumeIntentOutcome {
    pub intent_id: IntentId,
    pub state: IntentState,
    pub attempt_id: u64,
    pub worker_actor: String,
    pub state_version: u64,
}

/// Outcome of [`IntentStore::handoff_intent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffOutcome {
    pub intent_id: IntentId,
    pub state: IntentState,
    pub attempt_id: u64,
    pub active_worker: String,
    pub linked_missions: Vec<u64>,
    pub released_leases: u64,
    pub state_version: u64,
}

/// Deterministic summary returned by [`IntentStore::recover_after_reboot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntentRecoveryReport {
    pub boot_generation: u64,
    pub suspended_intent_ids: Vec<IntentId>,
    pub reconciled_transition_ids: Vec<IntentId>,
    pub released_lease_ids: Vec<u64>,
    /// Always `0` — live capability grants are never persisted or revived across reboots.
    pub revived_grants: u64,
}

/// Bounded in-memory store coordinating persistent intents, isolated service leases,
/// wait checkpoints, request deduplication, and zero-grant reboot recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentStore {
    pub(crate) intents: Vec<IntentRecord>,
    pub(crate) leases: Vec<ServiceLease>,
    pub(crate) idempotency: Vec<IdempotencyRecord>,
    pub(crate) next_intent_id: u64,
    pub(crate) next_attempt_id: u64,
    pub(crate) next_lease_id: u64,
    pub(crate) next_checkpoint_id: u64,
    pub(crate) boot_generation: u64,
}

impl Default for IntentStore {
    fn default() -> Self {
        Self::new()
    }
}

impl IntentStore {
    /// Creates an empty [`IntentStore`] starting at boot generation `1`.
    pub fn new() -> Self {
        Self {
            intents: Vec::new(),
            leases: Vec::new(),
            idempotency: Vec::new(),
            next_intent_id: 1,
            next_attempt_id: 1,
            next_lease_id: 1,
            next_checkpoint_id: 1,
            boot_generation: 1,
        }
    }

    /// Returns the monotonic boot generation used to fence stale pre-reboot workers.
    pub const fn boot_generation(&self) -> u64 {
        self.boot_generation
    }

    /// Returns all retained intents.
    pub fn all(&self) -> &[IntentRecord] {
        &self.intents
    }

    /// Returns all retained service leases (active and released).
    pub fn all_leases(&self) -> &[ServiceLease] {
        &self.leases
    }

    /// Looks up an intent by stable [`IntentId`].
    pub fn get(&self, id: IntentId) -> Option<&IntentRecord> {
        self.intents.iter().find(|r| r.id == id)
    }

    /// Mutably looks up an intent by stable [`IntentId`].
    pub fn get_mut(&mut self, id: IntentId) -> Option<&mut IntentRecord> {
        self.intents.iter_mut().find(|r| r.id == id)
    }

    /// Counts currently unreleased leases belonging to `id`.
    pub fn active_lease_count(&self, id: IntentId) -> u64 {
        self.leases
            .iter()
            .filter(|l| l.intent_id == id && !l.released)
            .count() as u64
    }

    /// Returns all leases (active and released) belonging to `id`.
    pub fn leases_for_intent(&self, id: IntentId) -> Vec<&ServiceLease> {
        self.leases.iter().filter(|l| l.intent_id == id).collect()
    }

    /// Returns `true` when `intent_id` holds at least one active lease on `service_name`.
    pub fn is_service_usable_for(&self, intent_id: IntentId, service_name: &str) -> bool {
        let Some(rec) = self.get(intent_id) else {
            return false;
        };
        if !rec.state.is_active() {
            return false;
        }
        self.leases
            .iter()
            .any(|l| l.intent_id == intent_id && l.service_name == service_name && !l.released)
    }

    /// Creates a new persistent intent in [`IntentState::Planned`] with optional deduplication.
    pub fn create_intent(
        &mut self,
        params: NewIntentParams,
    ) -> Result<CreateIntentOutcome, IntentError> {
        let owner = validate_clean_text(&params.owner, IntentError::InvalidOwner)?;
        let objective = validate_clean_text(&params.objective, IntentError::InvalidObjective)?;
        validate_limits(&params.limits)?;

        if params.scope_references.len() > MAX_SCOPES_PER_INTENT {
            return Err(IntentError::TooManyScopes);
        }
        let mut scopes = Vec::with_capacity(params.scope_references.len());
        for raw_scope in &params.scope_references {
            let norm = validate_scope_reference(raw_scope)?;
            if !scopes.iter().any(|s| s == &norm) {
                scopes.push(norm);
            }
        }

        if params.success_checks.len() > MAX_SUCCESS_CHECKS {
            return Err(IntentError::TooManySuccessChecks);
        }
        let mut checks = Vec::with_capacity(params.success_checks.len());
        for raw_check in &params.success_checks {
            let clean = validate_clean_text(raw_check, IntentError::InvalidObjective)?;
            checks.push(clean);
        }

        let fp = create_request_fingerprint(&owner, &objective, &scopes, &params.limits, &checks);
        if let Some(key) = params.idempotency_key
            && let Some(existing) = self
                .idempotency
                .iter()
                .find(|entry| entry.owner == owner && entry.key == key)
        {
            if existing.fingerprint != fp {
                return Err(IntentError::IdempotencyConflict);
            }
            if let Some(rec) = self.get(existing.intent_id).cloned() {
                return Ok(CreateIntentOutcome {
                    intent: rec,
                    deduplicated: true,
                });
            }
        }

        if self.intents.len() >= MAX_RETAINED_INTENTS {
            if let Some(pos) = self.intents.iter().position(|r| r.state.is_terminal()) {
                let removed = self.intents.remove(pos);
                self.leases.retain(|l| l.intent_id != removed.id);
            } else {
                return Err(IntentError::StoreFull);
            }
        }

        let id = IntentId(self.alloc_intent_id());
        let record = IntentRecord {
            schema_version: String::from(INTENT_SCHEMA_VERSION),
            id,
            owner: owner.clone(),
            objective,
            scope_references: scopes,
            limits: params.limits,
            success_checks: checks,
            state: IntentState::Planned,
            linked_mission_ids: Vec::new(),
            linked_attempts: Vec::new(),
            blockers: Vec::new(),
            verified_receipt_ids: Vec::new(),
            completed_steps: Vec::new(),
            pinned_revision: None,
            active_checkpoint: None,
            pending_transition: None,
            state_version: 1,
            created_tick: params.now_tick,
            updated_tick: params.now_tick,
            last_wake_explanation: None,
        };
        self.intents.push(record.clone());
        if let Some(key) = params.idempotency_key {
            if self.idempotency.len() >= MAX_INTENT_IDEMPOTENCY_KEYS {
                self.idempotency.remove(0);
            }
            self.idempotency.push(IdempotencyRecord {
                owner,
                key,
                fingerprint: fp,
                intent_id: id,
            });
        }
        Ok(CreateIntentOutcome {
            intent: record,
            deduplicated: false,
        })
    }

    /// Starts a `Planned` intent or resumes a `Suspended`/`Waiting` intent under explicit
    /// live authorization (`ADR-0002`), creating a fresh fenced [`IntentAttempt`].
    pub fn resume_intent(
        &mut self,
        id: IntentId,
        worker_actor: &str,
        mission_id: Option<u64>,
        expected_revision: Option<&str>,
        authorized: bool,
        now_tick: u64,
    ) -> Result<ResumeIntentOutcome, IntentError> {
        if !authorized {
            return Err(IntentError::UnauthorizedResume);
        }
        let worker = validate_clean_text(worker_actor, IntentError::InvalidWorker)?;
        if let Some(rev) = expected_revision {
            let _ = validate_clean_text(rev, IntentError::RevisionMismatch)?;
        }

        let current_state = self.get(id).ok_or(IntentError::IntentNotFound)?.state;
        if current_state != IntentState::Running
            && !current_state.can_transition(IntentState::Running)
        {
            return Err(IntentError::InvalidTransition);
        }

        // Check revision compatibility against pinned revision or active checkpoint predicate.
        if let Some(req_rev) = expected_revision {
            let rec = self.get(id).expect("checked");
            if let Some(ref cp) = rec.active_checkpoint
                && let Some(ref cp_rev) = cp.verification_predicate.expected_revision
                && cp_rev != req_rev.trim()
            {
                return Err(IntentError::RevisionMismatch);
            }
        }

        let attempt_id = self.alloc_attempt_id();
        let boot_gen = self.boot_generation;
        let rec = self.get_mut(id).expect("checked");
        if !rec.limits.within_budget() {
            return Err(IntentError::BudgetExceeded);
        }
        if let Some(rev) = expected_revision {
            rec.pinned_revision = Some(String::from(rev.trim()));
        }

        // Close any stale paused/active attempts without touching other intents.
        for prev in &mut rec.linked_attempts {
            if matches!(prev.state, AttemptState::Active | AttemptState::Paused) {
                prev.state = AttemptState::HandedOff;
                prev.ended_tick = Some(now_tick);
                prev.owned_pids.clear();
            }
        }
        if let Some(mid) = mission_id
            && mid > 0
            && !rec.linked_mission_ids.contains(&mid)
            && rec.linked_mission_ids.len() < MAX_LINKED_MISSIONS
        {
            rec.linked_mission_ids.push(mid);
        }
        if rec.linked_attempts.len() >= MAX_ATTEMPTS_PER_INTENT {
            rec.linked_attempts.remove(0);
        }
        rec.linked_attempts.push(IntentAttempt {
            attempt_id,
            worker_actor: worker.clone(),
            mission_id: mission_id.filter(|&m| m > 0),
            state: AttemptState::Active,
            failure_reason: None,
            owned_pids: Vec::new(),
            shared_service_leases: Vec::new(),
            boot_generation: boot_gen,
            started_tick: now_tick,
            ended_tick: None,
        });
        rec.blockers.retain(|b| {
            b != "reboot_reauth_required" && b != "permission_expired" && b != "paused_by_operator"
        });
        rec.state = IntentState::Running;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        let state_version = rec.state_version;
        Ok(ResumeIntentOutcome {
            intent_id: id,
            state: IntentState::Running,
            attempt_id,
            worker_actor: worker,
            state_version,
        })
    }

    /// Transitions an active intent to [`IntentState::Suspended`], stopping only its owned
    /// attempts/PIDs and releasing each of its active service leases strictly once.
    pub fn pause_intent(
        &mut self,
        id: IntentId,
        reason: Option<&str>,
        now_tick: u64,
    ) -> Result<PauseIntentOutcome, IntentError> {
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if rec.state == IntentState::Suspended {
            // Already suspended: idempotent, zero additional lease releases.
            return Ok(PauseIntentOutcome {
                intent_id: id,
                state: IntentState::Suspended,
                released_leases: 0,
                released_charge_minor: 0,
                stopped_pids: Vec::new(),
                state_version: rec.state_version,
            });
        }
        if !rec.state.can_transition(IntentState::Suspended) {
            return Err(IntentError::InvalidTransition);
        }

        let clean_reason = reason
            .map(redact_intent_text)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| String::from("paused_by_operator"));

        let (released_leases, released_charge_minor) =
            self.release_intent_leases_once(id, now_tick);
        let rec = self.get_mut(id).expect("checked");
        let mut stopped_pids = Vec::new();
        for att in &mut rec.linked_attempts {
            if att.state == AttemptState::Active {
                att.state = AttemptState::Paused;
                att.ended_tick = Some(now_tick);
                stopped_pids.append(&mut att.owned_pids);
            }
        }
        push_blocker_unique(&mut rec.blockers, &clean_reason);
        rec.state = IntentState::Suspended;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        rec.last_wake_explanation = Some(format!("paused: {clean_reason}"));
        let state_version = rec.state_version;
        Ok(PauseIntentOutcome {
            intent_id: id,
            state: IntentState::Suspended,
            released_leases,
            released_charge_minor,
            stopped_pids,
            state_version,
        })
    }

    /// Cancels a non-terminal intent, stopping ONLY its owned attempts/PIDs, releasing its
    /// service leases & charges strictly once, and preserving all historical evidence.
    pub fn cancel_intent(
        &mut self,
        id: IntentId,
        reason: Option<&str>,
        now_tick: u64,
    ) -> Result<CancelIntentOutcome, IntentError> {
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.state.can_transition(IntentState::Cancelled) {
            return Err(IntentError::InvalidTransition);
        }
        let clean_reason = reason
            .map(redact_intent_text)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| String::from("cancelled_by_operator"));

        let (released_leases, released_charge_minor) =
            self.release_intent_leases_once(id, now_tick);
        let rec = self.get_mut(id).expect("checked");
        let mut stopped_pids = Vec::new();
        for att in &mut rec.linked_attempts {
            if matches!(att.state, AttemptState::Active | AttemptState::Paused) {
                att.state = AttemptState::Cancelled;
                att.ended_tick = Some(now_tick);
                stopped_pids.append(&mut att.owned_pids);
            }
        }
        if let Some(ref mut cp) = rec.active_checkpoint {
            cp.resolved = true;
        }
        push_blocker_unique(&mut rec.blockers, &clean_reason);
        rec.state = IntentState::Cancelled;
        rec.pending_transition = None;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        rec.last_wake_explanation = Some(format!("cancelled: {clean_reason}"));
        let state_version = rec.state_version;
        Ok(CancelIntentOutcome {
            intent_id: id,
            state: IntentState::Cancelled,
            released_leases,
            released_charge_minor,
            stopped_pids,
            state_version,
        })
    }

    /// Hands off an intent to a replacement worker (and optional new mission ID), preserving
    /// `IntentId`, prior failures, linked missions, and verified receipts.
    pub fn handoff_intent(
        &mut self,
        id: IntentId,
        new_worker: &str,
        new_mission_id: Option<u64>,
        reason: Option<&str>,
        prior_failed: bool,
        now_tick: u64,
    ) -> Result<HandoffOutcome, IntentError> {
        let worker = validate_clean_text(new_worker, IntentError::InvalidWorker)?;
        let current_state = self.get(id).ok_or(IntentError::IntentNotFound)?.state;
        if current_state.is_terminal() {
            return Err(IntentError::InvalidTransition);
        }
        let clean_reason = reason
            .map(redact_intent_text)
            .filter(|s| !s.trim().is_empty());

        // Release leases held by the superseded attempt strictly once.
        let prev_active_attempt_id = self.get(id).and_then(IntentRecord::active_attempt_id);
        let released_leases = if let Some(prev_aid) = prev_active_attempt_id {
            self.release_attempt_leases_once(id, prev_aid, now_tick).0
        } else {
            0
        };

        let next_attempt_id = self.alloc_attempt_id();
        let boot_gen = self.boot_generation;
        let rec = self.get_mut(id).expect("checked");

        for prev in &mut rec.linked_attempts {
            if matches!(prev.state, AttemptState::Active | AttemptState::Paused) {
                prev.state = if prior_failed {
                    AttemptState::Failed
                } else {
                    AttemptState::HandedOff
                };
                if prev.failure_reason.is_none() {
                    prev.failure_reason = clean_reason.clone();
                }
                prev.ended_tick = Some(now_tick);
                prev.owned_pids.clear();
            }
        }
        if let Some(mid) = new_mission_id
            && mid > 0
            && !rec.linked_mission_ids.contains(&mid)
            && rec.linked_mission_ids.len() < MAX_LINKED_MISSIONS
        {
            rec.linked_mission_ids.push(mid);
        }

        // Preserve Suspended state on reboot/lock until explicitly re-authorized; otherwise run.
        let (next_state, attempt_state) = match rec.state {
            IntentState::Suspended => (IntentState::Suspended, AttemptState::Paused),
            IntentState::Waiting => (IntentState::Waiting, AttemptState::Active),
            _ => (IntentState::Running, AttemptState::Active),
        };
        if rec.linked_attempts.len() >= MAX_ATTEMPTS_PER_INTENT {
            rec.linked_attempts.remove(0);
        }
        rec.linked_attempts.push(IntentAttempt {
            attempt_id: next_attempt_id,
            worker_actor: worker.clone(),
            mission_id: new_mission_id.filter(|&m| m > 0),
            state: attempt_state,
            failure_reason: None,
            owned_pids: Vec::new(),
            shared_service_leases: Vec::new(),
            boot_generation: boot_gen,
            started_tick: now_tick,
            ended_tick: None,
        });
        rec.state = next_state;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        let linked_missions = rec.linked_mission_ids.clone();
        let state_version = rec.state_version;
        Ok(HandoffOutcome {
            intent_id: id,
            state: next_state,
            attempt_id: next_attempt_id,
            active_worker: worker,
            linked_missions,
            released_leases,
            state_version,
        })
    }

    /// Attaches a worker-owned PID to the currently active attempt of `id`.
    pub fn attach_owned_pid(&mut self, id: IntentId, pid: u64) -> Result<(), IntentError> {
        if pid == 0 {
            return Err(IntentError::InvalidIntentId);
        }
        let rec = self.get_mut(id).ok_or(IntentError::IntentNotFound)?;
        let att = rec
            .linked_attempts
            .iter_mut()
            .rev()
            .find(|a| a.state == AttemptState::Active)
            .ok_or(IntentError::NoActiveAttempt)?;
        if !att.owned_pids.contains(&pid) {
            att.owned_pids.push(pid);
        }
        Ok(())
    }

    /// Acquires an isolated shared-service lease bound to the active attempt of `id`.
    pub fn acquire_service_lease(
        &mut self,
        id: IntentId,
        service_name: &str,
        charge_minor: u64,
        now_tick: u64,
    ) -> Result<ServiceLease, IntentError> {
        let svc = service_name.trim();
        let valid_svc = svc
            .strip_prefix("service:")
            .map_or_else(|| is_valid_service_name(svc), is_valid_service_name);
        if !valid_svc {
            return Err(IntentError::InvalidServiceName);
        }
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.state.is_active() {
            return Err(IntentError::InvalidTransition);
        }
        let attempt_id = rec
            .active_attempt_id()
            .ok_or(IntentError::NoActiveAttempt)?;
        let projected = rec.limits.spent_minor.saturating_add(charge_minor);
        if rec.limits.spend_ceiling_minor > 0 && projected > rec.limits.spend_ceiling_minor {
            return Err(IntentError::BudgetExceeded);
        }

        let lease_id = self.alloc_lease_id();
        let lease = ServiceLease {
            lease_id,
            intent_id: id,
            attempt_id,
            service_name: String::from(svc),
            charge_minor,
            released: false,
            release_count: 0,
            acquired_tick: now_tick,
            released_tick: None,
        };
        self.leases.push(lease.clone());
        let rec = self.get_mut(id).expect("checked");
        rec.limits.spent_minor = projected;
        if let Some(att) = rec
            .linked_attempts
            .iter_mut()
            .find(|a| a.attempt_id == attempt_id)
        {
            att.shared_service_leases.push(lease_id);
        }
        rec.updated_tick = now_tick;
        Ok(lease)
    }

    /// Links a completed or active mission ID to `id`.
    pub fn link_mission(&mut self, id: IntentId, mission_id: u64) -> Result<(), IntentError> {
        if mission_id == 0 {
            return Err(IntentError::InvalidIntentId);
        }
        let rec = self.get_mut(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.linked_mission_ids.contains(&mission_id)
            && rec.linked_mission_ids.len() < MAX_LINKED_MISSIONS
        {
            rec.linked_mission_ids.push(mission_id);
        }
        Ok(())
    }

    /// Marks an earlier step as completed so continuation never replays prior side effects.
    pub fn record_step_completed(
        &mut self,
        id: IntentId,
        step_name: &str,
        now_tick: u64,
    ) -> Result<(), IntentError> {
        let clean = validate_clean_text(step_name, IntentError::InvalidStep)?;
        let rec = self.get_mut(id).ok_or(IntentError::IntentNotFound)?;
        if rec.state.is_terminal() {
            return Err(IntentError::InvalidTransition);
        }
        if !rec.completed_steps.iter().any(|s| s == &clean) {
            rec.completed_steps.push(clean);
        }
        rec.updated_tick = now_tick;
        Ok(())
    }

    /// Checks whether an independent step may run while `id` is waiting on a blocked step.
    pub fn can_run_independent_step(
        &self,
        id: IntentId,
        step_name: &str,
        step_dependencies: &[&str],
    ) -> Result<bool, IntentError> {
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if rec.state != IntentState::Waiting {
            return Ok(rec.state == IntentState::Running);
        }
        let Some(ref cp) = rec.active_checkpoint else {
            return Ok(false);
        };
        Ok(independent_step_allowed(cp, step_name, step_dependencies))
    }

    /// Records completion of an independent step while the blocked step remains `Waiting`.
    pub fn record_independent_step_complete(
        &mut self,
        id: IntentId,
        step_name: &str,
        step_dependencies: &[&str],
        now_tick: u64,
    ) -> Result<(), IntentError> {
        if !self.can_run_independent_step(id, step_name, step_dependencies)? {
            return Err(IntentError::InvalidTransition);
        }
        self.record_step_completed(id, step_name, now_tick)
    }

    /// Transitions a `Running` or `Waiting` intent to [`IntentState::Verifying`].
    pub fn begin_verifying(&mut self, id: IntentId, now_tick: u64) -> Result<u64, IntentError> {
        let rec = self.get_mut(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.state.can_transition(IntentState::Verifying) {
            return Err(IntentError::InvalidTransition);
        }
        rec.state = IntentState::Verifying;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        Ok(rec.state_version)
    }

    /// Attaches an already verified receipt ID to `id` (preserved across handoffs/reboots).
    pub fn attach_verified_receipt(
        &mut self,
        id: IntentId,
        receipt_id: u64,
    ) -> Result<(), IntentError> {
        if receipt_id == 0 {
            return Err(IntentError::MissingVerifiedReceipt);
        }
        let rec = self.get_mut(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.verified_receipt_ids.contains(&receipt_id) {
            rec.verified_receipt_ids.push(receipt_id);
        }
        Ok(())
    }

    /// Completes `id` using a concrete [`ProofReceipt`], strictly requiring `ReceiptState::Verified`,
    /// non-stale evidence, and matching mission/scope linkage.
    pub fn complete_intent_with_receipt(
        &mut self,
        id: IntentId,
        receipt: &ProofReceipt,
        now_tick: u64,
    ) -> Result<u64, IntentError> {
        if receipt.receipt_id == 0 {
            return Err(IntentError::MissingVerifiedReceipt);
        }
        if receipt.state != ReceiptState::Verified || receipt.historical_stale {
            return Err(IntentError::UnverifiedReceipt);
        }
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        validate_receipt_matches_intent(rec, receipt)?;
        self.complete_intent(id, receipt.receipt_id, true, now_tick)
    }

    /// Completes `id` by looking up `receipt_id` inside a [`ReceiptLedger`].
    pub fn complete_intent_with_ledger(
        &mut self,
        id: IntentId,
        receipt_id: u64,
        ledger: &ReceiptLedger,
        now_tick: u64,
    ) -> Result<u64, IntentError> {
        if receipt_id == 0 {
            return Err(IntentError::MissingVerifiedReceipt);
        }
        let receipt = ledger
            .get(receipt_id)
            .ok_or(IntentError::MissingVerifiedReceipt)?;
        self.complete_intent_with_receipt(id, receipt, now_tick)
    }

    /// Completes `id` when `receipt_id` is explicitly verified (either pre-attached or
    /// confirmed via `receipt_verified == true`), releasing active leases strictly once.
    pub fn complete_intent(
        &mut self,
        id: IntentId,
        receipt_id: u64,
        receipt_verified: bool,
        now_tick: u64,
    ) -> Result<u64, IntentError> {
        if receipt_id == 0 {
            return Err(IntentError::MissingVerifiedReceipt);
        }
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.state.can_transition(IntentState::Completed) {
            return Err(IntentError::InvalidTransition);
        }
        if !receipt_verified && !rec.verified_receipt_ids.contains(&receipt_id) {
            return Err(IntentError::UnverifiedReceipt);
        }

        let _ = self.release_intent_leases_once(id, now_tick);
        let rec = self.get_mut(id).expect("checked");
        if !rec.verified_receipt_ids.contains(&receipt_id) {
            rec.verified_receipt_ids.push(receipt_id);
        }
        for att in &mut rec.linked_attempts {
            if att.state == AttemptState::Active {
                att.state = AttemptState::Completed;
                att.ended_tick = Some(now_tick);
                att.owned_pids.clear();
            }
        }
        rec.state = IntentState::Completed;
        rec.pending_transition = None;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        Ok(rec.state_version)
    }

    pub(super) fn release_intent_leases_once(&mut self, id: IntentId, now_tick: u64) -> (u64, u64) {
        let mut released_count = 0u64;
        let mut released_charge = 0u64;
        for lease in &mut self.leases {
            if lease.intent_id == id && !lease.released {
                lease.released = true;
                lease.release_count = lease.release_count.saturating_add(1);
                lease.released_tick = Some(now_tick);
                released_count = released_count.saturating_add(1);
                released_charge = released_charge.saturating_add(lease.charge_minor);
            }
        }
        (released_count, released_charge)
    }

    fn release_attempt_leases_once(
        &mut self,
        id: IntentId,
        attempt_id: u64,
        now_tick: u64,
    ) -> (u64, u64) {
        let mut released_count = 0u64;
        let mut released_charge = 0u64;
        for lease in &mut self.leases {
            if lease.intent_id == id && lease.attempt_id == attempt_id && !lease.released {
                lease.released = true;
                lease.release_count = lease.release_count.saturating_add(1);
                lease.released_tick = Some(now_tick);
                released_count = released_count.saturating_add(1);
                released_charge = released_charge.saturating_add(lease.charge_minor);
            }
        }
        (released_count, released_charge)
    }

    fn alloc_intent_id(&mut self) -> u64 {
        let id = self.next_intent_id.max(1);
        self.next_intent_id = id.saturating_add(1).max(1);
        id
    }

    fn alloc_attempt_id(&mut self) -> u64 {
        let id = self.next_attempt_id.max(1);
        self.next_attempt_id = id.saturating_add(1).max(1);
        id
    }

    fn alloc_lease_id(&mut self) -> u64 {
        let id = self.next_lease_id.max(1);
        self.next_lease_id = id.saturating_add(1).max(1);
        id
    }

    pub(super) fn alloc_checkpoint_id(&mut self) -> u64 {
        let id = self.next_checkpoint_id.max(1);
        self.next_checkpoint_id = id.saturating_add(1).max(1);
        id
    }
}

fn validate_limits(limits: &IntentLimits) -> Result<(), IntentError> {
    if limits.time_limit_ms == 0 || limits.time_limit_ms > MAX_INTENT_TIME_LIMIT_MS {
        return Err(IntentError::InvalidLimits);
    }
    if limits.spent_minor > limits.spend_ceiling_minor && limits.spend_ceiling_minor > 0 {
        return Err(IntentError::BudgetExceeded);
    }
    Ok(())
}

fn validate_receipt_matches_intent(
    intent: &IntentRecord,
    receipt: &ProofReceipt,
) -> Result<(), IntentError> {
    if let Some(rmid) = receipt.mission_id
        && !intent.linked_mission_ids.is_empty()
        && !intent.linked_mission_ids.contains(&rmid)
    {
        return Err(IntentError::ReceiptMismatch);
    }
    if receipt.authorized_target.starts_with('/') && !intent.scope_references.is_empty() {
        let has_ws_scope = intent.scope_references.iter().any(|s| s.starts_with('/'));
        if has_ws_scope {
            let covered = intent
                .scope_references
                .iter()
                .filter(|s| s.starts_with('/'))
                .any(|scope| path_within_scope(&receipt.authorized_target, scope));
            if !covered {
                return Err(IntentError::ReceiptMismatch);
            }
        }
    }
    Ok(())
}

pub(super) fn push_blocker_unique(blockers: &mut Vec<String>, raw: &str) {
    let clean = redact_intent_text(raw);
    if clean.trim().is_empty() || blockers.iter().any(|b| b == &clean) {
        return;
    }
    if blockers.len() >= MAX_BLOCKERS_PER_INTENT {
        blockers.remove(0);
    }
    blockers.push(clean);
}

fn create_request_fingerprint(
    owner: &str,
    objective: &str,
    scopes: &[String],
    limits: &IntentLimits,
    checks: &[String],
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for chunk in [owner.as_bytes(), &[0], objective.as_bytes(), &[0]] {
        h = fnv1a_mix(h, chunk);
    }
    for s in scopes {
        h = fnv1a_mix(h, s.as_bytes());
        h = fnv1a_mix(h, &[1]);
    }
    h = fnv1a_mix(h, &limits.time_limit_ms.to_le_bytes());
    h = fnv1a_mix(h, &limits.spend_ceiling_minor.to_le_bytes());
    h = fnv1a_mix(h, &limits.retry_limit.to_le_bytes());
    for c in checks {
        h = fnv1a_mix(h, c.as_bytes());
        h = fnv1a_mix(h, &[2]);
    }
    h
}

fn fnv1a_mix(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}
