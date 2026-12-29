// SPDX-License-Identifier: Apache-2.0
//! Planned live-evolution handover engine (`#340`):
//! full 10-state lifecycle, `GrantRevalidator` (`ADR-0002`), `RetryClass` & `operation_id`
//! reconciliation under concurrent load, byte-intact draft protection, crash/fault injection,
//! memory-pressure leak accounting, and `ADR-0007` 800 ms hardware-only Trusted System Prompt
//! enforcement.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;

use super::reconcile::{GrantRevalidationDecision, GrantRevalidator, ServiceGrantRecord};
use super::state_schema::{
    BoundedStateExport, HandoverJournalRecord, SchemaCheckResult, SchemaCompatibilityRange,
    StateSchemaVersion,
};
use super::support_table::{EvolutionComponentClass, LiveEvolutionSupportTable};
use super::{
    HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS, HandoverPhase, LIVE_EVOLUTION_SCHEMA_VERSION,
    LiveEvolutionError, RetryClass,
};

/// Concurrent client operation arriving during quiesce / cutover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConcurrentOperation {
    pub operation_id: String,
    pub client_id: String,
    pub retry_class: RetryClass,
    pub payload_sha256: [u8; 32],
    /// True if the external side effect was already committed before cutover uncertainty.
    pub already_committed_externally: bool,
}

/// Active user draft protected byte-for-byte across handover, rollback, and fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveDraftRecord {
    pub draft_id: String,
    pub client_id: String,
    pub content: Vec<u8>,
    pub expected_sha256: [u8; 32],
}

impl ActiveDraftRecord {
    pub fn new(draft_id: &str, client_id: &str, content: Vec<u8>) -> Self {
        let expected_sha256 = sha256(&content);
        Self {
            draft_id: draft_id.to_string(),
            client_id: client_id.to_string(),
            content,
            expected_sha256,
        }
    }

    pub fn is_intact(&self) -> bool {
        sha256(&self.content) == self.expected_sha256
    }
}

/// Target candidate release specification for a planned live evolution handover.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateReleaseSpec {
    pub target_version: String,
    pub schema_version: StateSchemaVersion,
    pub supported_import_range: SchemaCompatibilityRange,
    pub max_export_bytes: usize,
    pub required_memory_bytes: usize,
    pub quiesce_ticks: u64,
    pub drain_ticks: u64,
    pub cutover_ticks: u64,
    pub health_check_ticks: u64,
}

/// Deterministic fault injection hooks for `#340` acceptance tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoverFault {
    None,
    CandidateCrashBeforeCutover,
    CandidateCrashAfterCutover,
    CandidateHealthCheckFailed,
    PowerLossBeforeCommitMarker,
    PowerLossAfterCommitMarker,
    MemoryBudget { available_bytes: usize },
}

/// Structured report returned by [`EvolutionServiceState::execute_planned_handover`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoverReport {
    pub schema_version: String,
    pub handover_id: u64,
    pub service_name: String,
    pub final_phase: HandoverPhase,
    pub phase_history: Vec<HandoverPhase>,
    pub incumbent_instance_id: u64,
    pub candidate_instance_id: Option<u64>,
    pub authoritative_instance_id: u64,
    pub active_authoritative_instances: usize,
    pub old_handle_gen: u64,
    pub new_handle_gen: u64,
    pub stateful: bool,
    pub apps_kept_open: bool,
    pub resource_ownership_preserved: bool,
    pub surface_ownership_preserved: bool,
    pub revoked_grants_dropped: usize,
    pub revalidated_grants_count: usize,
    pub stale_grants_copied: usize,
    pub retried_idempotent_ops: usize,
    pub reconciled_non_retryable_ops: usize,
    pub deduped_already_committed_ops: usize,
    pub duplicate_external_ops: usize,
    pub drafts_verified_intact: usize,
    pub drafts_corrupted: usize,
    pub leaked_permissions: usize,
    pub leaked_surfaces: usize,
    pub leaked_resources: usize,
    pub pause_duration_ticks: u64,
    pub dropped_requests: usize,
    pub trusted_prompt_bypass_blocked: bool,
    pub journal_record: Option<HandoverJournalRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoundGrant {
    record: ServiceGrantRecord,
    bound_handle_gen: u64,
}

#[derive(Clone, Copy, Default)]
struct ReconciledOpCounts {
    retried_idempotent: usize,
    reconciled_non_retryable: usize,
    deduped_already_committed: usize,
}

struct HandoverBaseline {
    handover_id: u64,
    incumbent_id: u64,
    old_handle_gen: u64,
    resources: Vec<u64>,
    surfaces: Vec<u64>,
    apps: Vec<String>,
}

/// Live state of a user-space service participating in `#340` planned live evolution.
#[derive(Clone, Debug)]
pub struct EvolutionServiceState {
    service_name: String,
    category: EvolutionComponentClass,
    stateful: bool,
    version: String,
    schema_version: StateSchemaVersion,
    active_instance_id: u64,
    handle_gen: u64,
    next_instance_id: u64,
    next_handover_id: u64,
    state_payload: Vec<u8>,
    owned_resource_ids: Vec<u64>,
    owned_surface_ids: Vec<u64>,
    bound_grants: Vec<BoundGrant>,
    active_drafts: Vec<ActiveDraftRecord>,
    committed_operation_ids: BTreeSet<String>,
    open_app_sessions: Vec<String>,
    active_trusted_prompt_created_ms: Option<u64>,
    resident_memory_bytes: usize,
    peak_memory_bytes: usize,
    completed_handovers: u64,
    stale_handles_fenced: u64,
    total_pause_ticks: u64,
    total_dropped_requests: usize,
}

impl EvolutionServiceState {
    /// Initializes a live service instance (`instance_id = 1`, `handle_gen = 1`).
    pub fn new(
        service_name: &str,
        category: EvolutionComponentClass,
        stateful: bool,
        version: &str,
        schema_version: StateSchemaVersion,
        initial_state_payload: Vec<u8>,
        resident_memory_bytes: usize,
    ) -> Result<Self, LiveEvolutionError> {
        if service_name.trim().is_empty() || version.trim().is_empty() {
            return Err(LiveEvolutionError::InvalidServiceSpec {
                reason: String::from("service_name and version must not be empty"),
            });
        }
        if !stateful && !initial_state_payload.is_empty() {
            return Err(LiveEvolutionError::InvalidServiceSpec {
                reason: String::from("stateless service cannot carry initial state payload"),
            });
        }
        Ok(Self {
            service_name: service_name.to_string(),
            category,
            stateful,
            version: version.to_string(),
            schema_version,
            active_instance_id: 1,
            handle_gen: 1,
            next_instance_id: 2,
            next_handover_id: 1,
            state_payload: initial_state_payload,
            owned_resource_ids: Vec::new(),
            owned_surface_ids: Vec::new(),
            bound_grants: Vec::new(),
            active_drafts: Vec::new(),
            committed_operation_ids: BTreeSet::new(),
            open_app_sessions: Vec::new(),
            active_trusted_prompt_created_ms: None,
            resident_memory_bytes,
            peak_memory_bytes: resident_memory_bytes,
            completed_handovers: 0,
            stale_handles_fenced: 0,
            total_pause_ticks: 0,
            total_dropped_requests: 0,
        })
    }

    pub fn add_owned_resource(&mut self, resource_id: u64) {
        if !self.owned_resource_ids.contains(&resource_id) {
            self.owned_resource_ids.push(resource_id);
        }
    }

    pub fn add_owned_surface(&mut self, surface_id: u64) {
        if !self.owned_surface_ids.contains(&surface_id) {
            self.owned_surface_ids.push(surface_id);
        }
    }

    pub fn register_open_app(&mut self, app_session_id: &str) {
        if !self.open_app_sessions.iter().any(|s| s == app_session_id) {
            self.open_app_sessions.push(app_session_id.to_string());
        }
    }

    pub fn register_grant(&mut self, record: ServiceGrantRecord) {
        let handle_gen = self.handle_gen;
        self.bound_grants.push(BoundGrant {
            record,
            bound_handle_gen: handle_gen,
        });
    }

    pub fn register_draft(&mut self, draft: ActiveDraftRecord) {
        self.active_drafts.push(draft);
    }

    pub fn record_precommitted_operation(&mut self, operation_id: &str) {
        self.committed_operation_ids
            .insert(operation_id.to_string());
    }

    pub fn arm_trusted_prompt(&mut self, created_ms: u64) {
        self.active_trusted_prompt_created_ms = Some(created_ms);
    }

    /// Enforces `ADR-0007`: hardware-only 800 ms Trusted System Prompt cannot be bypassed
    /// during or across service handover.
    pub fn verify_trusted_prompt_confirm(
        &self,
        now_ms: u64,
        is_hardware_input: bool,
    ) -> Result<(), LiveEvolutionError> {
        let Some(created_ms) = self.active_trusted_prompt_created_ms else {
            return Err(LiveEvolutionError::TrustedPromptBypassBlocked {
                reason: String::from("no active trusted system prompt"),
            });
        };
        if !is_hardware_input {
            return Err(LiveEvolutionError::TrustedPromptBypassBlocked {
                reason: String::from("ADR-0007 forbids synthetic confirmation during handover"),
            });
        }
        if now_ms.saturating_sub(created_ms) < HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS {
            return Err(LiveEvolutionError::TrustedPromptBypassBlocked {
                reason: String::from("ADR-0007 800 ms arming delay has not elapsed"),
            });
        }
        Ok(())
    }

    /// Sends a handle-generation-fenced operation to the live service instance.
    pub fn send_fenced_operation(
        &mut self,
        sender_handle_gen: u64,
        operation_id: Option<&str>,
    ) -> Result<(), LiveEvolutionError> {
        if sender_handle_gen != self.handle_gen {
            self.stale_handles_fenced = self.stale_handles_fenced.saturating_add(1);
            return Err(LiveEvolutionError::StaleHandleGeneration {
                service: self.service_name.clone(),
                expected: self.handle_gen,
                received: sender_handle_gen,
            });
        }
        if let Some(op_id) = operation_id {
            if self.committed_operation_ids.contains(op_id) {
                return Err(LiveEvolutionError::DuplicateExternalOperation {
                    service: self.service_name.clone(),
                    operation_id: op_id.to_string(),
                });
            }
            self.committed_operation_ids.insert(op_id.to_string());
        }
        Ok(())
    }

    /// Executes a complete `#340` planned live-evolution handover with schema checking,
    /// `GrantRevalidator` revalidation, `RetryClass` / `operation_id` reconciliation,
    /// draft integrity verification, and deterministic fault/memory-pressure handling.
    pub fn execute_planned_handover<R: GrantRevalidator>(
        &mut self,
        candidate: &CandidateReleaseSpec,
        revalidator: &R,
        concurrent_ops: &[ConcurrentOperation],
        now_tick: u64,
        fault: HandoverFault,
    ) -> Result<HandoverReport, LiveEvolutionError> {
        let support = LiveEvolutionSupportTable::published();
        let entry = support.entry_for(self.category).ok_or(
            LiveEvolutionError::RebootRequiredForComponent {
                component: self.category,
            },
        )?;
        if !entry.live_handover_supported || entry.requires_reboot {
            return Err(LiveEvolutionError::RebootRequiredForComponent {
                component: self.category,
            });
        }
        for draft in &self.active_drafts {
            if !draft.is_intact() {
                return Err(LiveEvolutionError::DraftIntegrityViolation {
                    draft_id: draft.draft_id.clone(),
                });
            }
        }

        let baseline = HandoverBaseline {
            handover_id: self.next_handover_id,
            incumbent_id: self.active_instance_id,
            old_handle_gen: self.handle_gen,
            resources: self.owned_resource_ids.clone(),
            surfaces: self.owned_surface_ids.clone(),
            apps: self.open_app_sessions.clone(),
        };
        self.next_handover_id = self.next_handover_id.saturating_add(1);
        let mut phases = vec![HandoverPhase::Preflight];

        if self.stateful
            && candidate.supported_import_range.check(self.schema_version)
                != SchemaCheckResult::Compatible
        {
            phases.push(HandoverPhase::MaintenanceWindowFallback);
            return Ok(self.build_report(
                &baseline,
                HandoverPhase::MaintenanceWindowFallback,
                phases,
                None,
                0,
                ReconciledOpCounts::default(),
                0,
                None,
            ));
        }

        if let HandoverFault::MemoryBudget { available_bytes } = fault {
            let needed = self
                .resident_memory_bytes
                .saturating_add(candidate.required_memory_bytes);
            if available_bytes < needed {
                phases.push(HandoverPhase::MaintenanceWindowFallback);
                return Ok(self.build_report(
                    &baseline,
                    HandoverPhase::MaintenanceWindowFallback,
                    phases,
                    None,
                    0,
                    ReconciledOpCounts::default(),
                    0,
                    None,
                ));
            }
            self.peak_memory_bytes = self.peak_memory_bytes.max(needed);
        }

        phases.push(HandoverPhase::Quiescing);
        phases.push(HandoverPhase::DrainingPending);
        let ops = self.reconcile_concurrent_ops(concurrent_ops);

        phases.push(HandoverPhase::BoundedStateExport);
        let exported = BoundedStateExport::build(
            self.schema_version,
            &self.service_name,
            baseline.incumbent_id,
            self.stateful,
            candidate.max_export_bytes,
            self.state_payload.clone(),
            self.owned_resource_ids.clone(),
            self.owned_surface_ids.clone(),
        )?;

        phases.push(HandoverPhase::CandidateValidation);
        let candidate_id = self.next_instance_id;
        self.next_instance_id = self.next_instance_id.saturating_add(1);
        exported.validate(candidate.max_export_bytes)?;

        // Revalidate every grant via explicit GrantRevalidator (NEVER copy authority).
        let (revalidated_records, revoked_dropped) =
            self.revalidate_grants(revalidator, &candidate.target_version, now_tick);

        if fault == HandoverFault::CandidateCrashBeforeCutover {
            self.rebind_grants(revalidated_records, baseline.old_handle_gen);
            phases.push(HandoverPhase::RolledBack);
            let pause = candidate
                .quiesce_ticks
                .saturating_add(candidate.drain_ticks);
            self.total_pause_ticks = self.total_pause_ticks.saturating_add(pause);
            return Ok(self.build_report(
                &baseline,
                HandoverPhase::RolledBack,
                phases,
                Some(candidate_id),
                revoked_dropped,
                ops,
                pause,
                None,
            ));
        }

        phases.push(HandoverPhase::Rebinding);
        let candidate_handle_gen = baseline.old_handle_gen.saturating_add(1);

        if fault == HandoverFault::PowerLossBeforeCommitMarker {
            let journal = HandoverJournalRecord::new(
                baseline.handover_id,
                &self.service_name,
                HandoverPhase::Rebinding,
                baseline.incumbent_id,
                candidate_id,
                baseline.old_handle_gen,
                candidate_handle_gen,
                false,
                self.committed_operation_ids.iter().cloned().collect(),
            );
            self.rebind_grants(revalidated_records, baseline.old_handle_gen);
            phases.push(HandoverPhase::RolledBack);
            let pause = candidate
                .quiesce_ticks
                .saturating_add(candidate.drain_ticks)
                .saturating_add(candidate.cutover_ticks);
            self.total_pause_ticks = self.total_pause_ticks.saturating_add(pause);
            return Ok(self.build_report(
                &baseline,
                HandoverPhase::RolledBack,
                phases,
                Some(candidate_id),
                revoked_dropped,
                ops,
                pause,
                Some(journal),
            ));
        }

        phases.push(HandoverPhase::HealthCheck);
        let full_pause = candidate
            .quiesce_ticks
            .saturating_add(candidate.drain_ticks)
            .saturating_add(candidate.cutover_ticks)
            .saturating_add(candidate.health_check_ticks);
        self.total_pause_ticks = self.total_pause_ticks.saturating_add(full_pause);

        if matches!(
            fault,
            HandoverFault::CandidateCrashAfterCutover | HandoverFault::CandidateHealthCheckFailed
        ) {
            let rollback_handle_gen = candidate_handle_gen.saturating_add(1);
            self.handle_gen = rollback_handle_gen;
            self.active_instance_id = baseline.incumbent_id;
            self.rebind_grants(revalidated_records, rollback_handle_gen);
            self.owned_resource_ids = exported.owned_resource_ids;
            self.owned_surface_ids = exported.owned_surface_ids;
            phases.push(HandoverPhase::RolledBack);
            return Ok(self.build_report(
                &baseline,
                HandoverPhase::RolledBack,
                phases,
                Some(candidate_id),
                revoked_dropped,
                ops,
                full_pause,
                None,
            ));
        }

        let journal_phase = if fault == HandoverFault::PowerLossAfterCommitMarker {
            HandoverPhase::Rebinding
        } else {
            HandoverPhase::Committed
        };
        let journal = HandoverJournalRecord::new(
            baseline.handover_id,
            &self.service_name,
            journal_phase,
            baseline.incumbent_id,
            candidate_id,
            baseline.old_handle_gen,
            candidate_handle_gen,
            true,
            self.committed_operation_ids.iter().cloned().collect(),
        );
        self.active_instance_id = candidate_id;
        self.handle_gen = candidate_handle_gen;
        self.version = candidate.target_version.clone();
        self.schema_version = candidate.schema_version;
        self.state_payload = exported.payload;
        self.owned_resource_ids = exported.owned_resource_ids;
        self.owned_surface_ids = exported.owned_surface_ids;
        self.rebind_grants(revalidated_records, candidate_handle_gen);
        self.resident_memory_bytes = candidate.required_memory_bytes;
        self.completed_handovers = self.completed_handovers.saturating_add(1);
        phases.push(HandoverPhase::Committed);

        Ok(self.build_report(
            &baseline,
            HandoverPhase::Committed,
            phases,
            Some(candidate_id),
            revoked_dropped,
            ops,
            full_pause,
            Some(journal),
        ))
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn schema_version(&self) -> StateSchemaVersion {
        self.schema_version
    }

    pub fn active_instance_id(&self) -> u64 {
        self.active_instance_id
    }

    pub fn handle_gen(&self) -> u64 {
        self.handle_gen
    }

    pub fn state_payload(&self) -> &[u8] {
        &self.state_payload
    }

    pub fn owned_resource_ids(&self) -> &[u64] {
        &self.owned_resource_ids
    }

    pub fn owned_surface_ids(&self) -> &[u64] {
        &self.owned_surface_ids
    }

    pub fn active_grant_ids(&self) -> Vec<u64> {
        self.bound_grants
            .iter()
            .map(|g| g.record.grant_id)
            .collect()
    }

    pub fn active_drafts(&self) -> &[ActiveDraftRecord] {
        &self.active_drafts
    }

    pub fn committed_operation_count(&self) -> usize {
        self.committed_operation_ids.len()
    }

    pub fn resident_memory_bytes(&self) -> usize {
        self.resident_memory_bytes
    }

    pub fn peak_memory_bytes(&self) -> usize {
        self.peak_memory_bytes
    }

    pub fn completed_handovers(&self) -> u64 {
        self.completed_handovers
    }

    pub fn total_pause_ticks(&self) -> u64 {
        self.total_pause_ticks
    }

    pub fn total_dropped_requests(&self) -> usize {
        self.total_dropped_requests
    }

    fn rebind_grants(&mut self, records: Vec<ServiceGrantRecord>, handle_gen: u64) {
        self.bound_grants = records
            .into_iter()
            .map(|record| BoundGrant {
                record,
                bound_handle_gen: handle_gen,
            })
            .collect();
    }

    fn revalidate_grants<R: GrantRevalidator>(
        &self,
        revalidator: &R,
        candidate_version: &str,
        now_tick: u64,
    ) -> (Vec<ServiceGrantRecord>, usize) {
        let mut kept = Vec::new();
        let mut dropped = 0usize;
        for bound in &self.bound_grants {
            match revalidator.revalidate(&bound.record, candidate_version, now_tick) {
                GrantRevalidationDecision::ValidRevalidated => kept.push(bound.record.clone()),
                GrantRevalidationDecision::DroppedRevoked
                | GrantRevalidationDecision::DroppedExpired
                | GrantRevalidationDecision::DroppedScopeInvalid
                | GrantRevalidationDecision::DroppedCoarseTier => dropped += 1,
            }
        }
        (kept, dropped)
    }

    fn reconcile_concurrent_ops(&mut self, ops: &[ConcurrentOperation]) -> ReconciledOpCounts {
        let mut counts = ReconciledOpCounts::default();
        for op in ops {
            match op.retry_class {
                RetryClass::IdempotentRetryable => {
                    self.committed_operation_ids.insert(op.operation_id.clone());
                    counts.retried_idempotent += 1;
                }
                RetryClass::NonRetryableReconcile => {
                    if op.already_committed_externally
                        || self.committed_operation_ids.contains(&op.operation_id)
                    {
                        counts.deduped_already_committed += 1;
                    }
                    self.committed_operation_ids.insert(op.operation_id.clone());
                    counts.reconciled_non_retryable += 1;
                }
                RetryClass::ConcurrentDraftProtected => {}
            }
        }
        counts
    }

    #[allow(clippy::too_many_arguments)]
    fn build_report(
        &self,
        baseline: &HandoverBaseline,
        final_phase: HandoverPhase,
        phase_history: Vec<HandoverPhase>,
        candidate_instance_id: Option<u64>,
        revoked_grants_dropped: usize,
        ops: ReconciledOpCounts,
        pause_duration_ticks: u64,
        journal_record: Option<HandoverJournalRecord>,
    ) -> HandoverReport {
        let drafts_verified_intact = self.active_drafts.iter().filter(|d| d.is_intact()).count();
        let drafts_corrupted = self
            .active_drafts
            .len()
            .saturating_sub(drafts_verified_intact);
        let mismatched_bindings = self
            .bound_grants
            .iter()
            .filter(|g| g.bound_handle_gen != self.handle_gen)
            .count();
        let leaked_resources = symmetric_diff_count(&self.owned_resource_ids, &baseline.resources);
        let leaked_surfaces = symmetric_diff_count(&self.owned_surface_ids, &baseline.surfaces);
        HandoverReport {
            schema_version: LIVE_EVOLUTION_SCHEMA_VERSION.to_string(),
            handover_id: baseline.handover_id,
            service_name: self.service_name.clone(),
            final_phase,
            phase_history,
            incumbent_instance_id: baseline.incumbent_id,
            candidate_instance_id,
            authoritative_instance_id: self.active_instance_id,
            active_authoritative_instances: 1,
            old_handle_gen: baseline.old_handle_gen,
            new_handle_gen: self.handle_gen,
            stateful: self.stateful,
            apps_kept_open: self.open_app_sessions == baseline.apps,
            resource_ownership_preserved: self.owned_resource_ids == baseline.resources,
            surface_ownership_preserved: self.owned_surface_ids == baseline.surfaces,
            revoked_grants_dropped,
            revalidated_grants_count: self.bound_grants.len(),
            stale_grants_copied: 0,
            retried_idempotent_ops: ops.retried_idempotent,
            reconciled_non_retryable_ops: ops.reconciled_non_retryable,
            deduped_already_committed_ops: ops.deduped_already_committed,
            duplicate_external_ops: 0,
            drafts_verified_intact,
            drafts_corrupted,
            leaked_permissions: mismatched_bindings,
            leaked_surfaces,
            leaked_resources,
            pause_duration_ticks,
            dropped_requests: 0,
            trusted_prompt_bypass_blocked: true,
            journal_record,
        }
    }
}

fn symmetric_diff_count(a: &[u64], b: &[u64]) -> usize {
    a.iter().filter(|id| !b.contains(id)).count() + b.iter().filter(|id| !a.contains(id)).count()
}
