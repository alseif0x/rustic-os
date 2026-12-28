// SPDX-License-Identifier: Apache-2.0
//! Crash-safe phased retention compaction ([`CompactionPhase`], [`CompactInterruptPoint`])
//! and idempotent reboot reconciliation ([`ContinuumPrivacyStore::recover_after_reboot`]).

use alloc::string::String;
use alloc::vec::Vec;

use super::store::ContinuumPrivacyStore;
use super::{AuditObligationKind, CoverageLossReason, GapReason, RecoveryPlanState};

/// Explicit compaction lifecycle phase persisted across crash/interruption points.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompactionPhase {
    Idle,
    EvictingExpired,
    ReleasingAbandonedPins,
    TrimmingQuota,
    Committed,
}

impl CompactionPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::EvictingExpired => "evicting_expired",
            Self::ReleasingAbandonedPins => "releasing_abandoned_pins",
            Self::TrimmingQuota => "trimming_quota",
            Self::Committed => "committed",
        }
    }

    /// Returns `true` when compaction was interrupted mid-flight and requires reconciliation.
    pub const fn is_in_flight(self) -> bool {
        matches!(
            self,
            Self::EvictingExpired | Self::ReleasingAbandonedPins | Self::TrimmingQuota
        )
    }
}

/// Deterministic fault-injection hook allowing tests to interrupt compaction at any phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompactInterruptPoint {
    None,
    BeforeEvictingExpired,
    AfterEvictingExpired,
    AfterReleasingAbandonedPins,
    AfterTrimmingQuota,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompactionState {
    pub phase: CompactionPhase,
    pub interrupted: bool,
    pub generation: u64,
    pub last_started_tick: u64,
    pub last_committed_tick: Option<u64>,
}

impl CompactionState {
    pub const fn new() -> Self {
        Self {
            phase: CompactionPhase::Idle,
            interrupted: false,
            generation: 0,
            last_started_tick: 0,
            last_committed_tick: None,
        }
    }
}

/// Outcome of a full or deterministically interrupted compaction pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactionReport {
    pub generation: u64,
    pub completed: bool,
    pub phase: CompactionPhase,
    pub expired_journal_evicted: usize,
    pub expired_pins_evicted: usize,
    pub abandoned_pins_released: usize,
    pub quota_journal_trimmed: usize,
    pub quota_pins_trimmed: usize,
    pub retained_journal_bytes: usize,
    pub retained_pinned_bytes: usize,
    pub audit_link_id: Option<u64>,
}

/// Outcome of [`ContinuumPrivacyStore::recover_after_reboot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebootRecoveryReport {
    pub recovered_from_interrupted_phase: Option<CompactionPhase>,
    pub derived_cache_cleared: usize,
    pub compaction: CompactionReport,
    pub audit_link_id: u64,
}

impl ContinuumPrivacyStore {
    /// Runs full phased retention compaction to [`CompactionPhase::Committed`].
    pub fn compact(&mut self, now_tick: u64) -> CompactionReport {
        self.compact_with_interrupt(now_tick, CompactInterruptPoint::None)
    }

    /// Runs phased retention compaction, optionally interrupting deterministically at `interrupt`.
    ///
    /// Guarantees that:
    /// - Plane 3 (`audit_links`) is NEVER deleted or truncated.
    /// - Live workspace files (`live_files`) are NEVER mutated or deleted.
    /// - When completed (`CompactInterruptPoint::None`), `retained_journal_bytes <= max_journal_bytes`,
    ///   `retained_pinned_bytes <= max_pinned_bytes`, and `abandoned_pin_count == 0`.
    pub fn compact_with_interrupt(
        &mut self,
        now_tick: u64,
        interrupt: CompactInterruptPoint,
    ) -> CompactionReport {
        self.compaction.generation = self.compaction.generation.saturating_add(1);
        let generation = self.compaction.generation;
        self.compaction.last_started_tick = now_tick;
        self.compaction.interrupted = false;

        let mut expired_journal_evicted = 0usize;
        let mut expired_pins_evicted = 0usize;
        let mut abandoned_pins_released = 0usize;
        let mut quota_journal_trimmed = 0usize;
        let mut quota_pins_trimmed = 0usize;

        // Phase 1: EvictingExpired
        self.compaction.phase = CompactionPhase::EvictingExpired;
        if interrupt == CompactInterruptPoint::BeforeEvictingExpired {
            self.compaction.interrupted = true;
            return self.build_compaction_report(
                generation,
                false,
                expired_journal_evicted,
                expired_pins_evicted,
                abandoned_pins_released,
                quota_journal_trimmed,
                quota_pins_trimmed,
                None,
            );
        }
        let (ej, ep) = self.phase_evict_expired(now_tick);
        expired_journal_evicted = ej;
        expired_pins_evicted = ep;
        if interrupt == CompactInterruptPoint::AfterEvictingExpired {
            self.compaction.interrupted = true;
            return self.build_compaction_report(
                generation,
                false,
                expired_journal_evicted,
                expired_pins_evicted,
                abandoned_pins_released,
                quota_journal_trimmed,
                quota_pins_trimmed,
                None,
            );
        }

        // Phase 2: ReleasingAbandonedPins
        self.compaction.phase = CompactionPhase::ReleasingAbandonedPins;
        abandoned_pins_released = self.phase_release_abandoned_pins(now_tick);
        if interrupt == CompactInterruptPoint::AfterReleasingAbandonedPins {
            self.compaction.interrupted = true;
            return self.build_compaction_report(
                generation,
                false,
                expired_journal_evicted,
                expired_pins_evicted,
                abandoned_pins_released,
                quota_journal_trimmed,
                quota_pins_trimmed,
                None,
            );
        }

        // Phase 3: TrimmingQuota
        self.compaction.phase = CompactionPhase::TrimmingQuota;
        let (qj, qp) = self.phase_trim_quota(now_tick);
        quota_journal_trimmed = qj;
        quota_pins_trimmed = qp;
        if interrupt == CompactInterruptPoint::AfterTrimmingQuota {
            self.compaction.interrupted = true;
            return self.build_compaction_report(
                generation,
                false,
                expired_journal_evicted,
                expired_pins_evicted,
                abandoned_pins_released,
                quota_journal_trimmed,
                quota_pins_trimmed,
                None,
            );
        }

        // Phase 4: Committed
        self.compaction.phase = CompactionPhase::Committed;
        self.compaction.interrupted = false;
        self.compaction.last_committed_tick = Some(now_tick);
        let audit_link_id = self.append_internal_audit_link(
            AuditObligationKind::CompactionCompleted,
            None,
            now_tick,
            "Continuum retention compaction committed within configured bounds.",
        );
        self.build_compaction_report(
            generation,
            true,
            expired_journal_evicted,
            expired_pins_evicted,
            abandoned_pins_released,
            quota_journal_trimmed,
            quota_pins_trimmed,
            Some(audit_link_id),
        )
    }

    /// Reconciles interrupted compaction and ephemeral caches cleanly across a simulated reboot.
    ///
    /// - Clears all ephemeral derived caches (zero stale cache revival).
    /// - Preserves revoked scopes (`ADR-0002`: zero grant/source revival across reboot).
    /// - Records an explicit [`GapReason::CompactionInterrupted`] gap when recovering from an
    ///   in-flight compaction crash.
    /// - Runs an idempotent full compaction pass to [`CompactionPhase::Committed`].
    /// - Preserves 100% of Plane 3 (`audit_links`) and unrelated live workspace files.
    pub fn recover_after_reboot(&mut self, now_tick: u64) -> RebootRecoveryReport {
        let interrupted_phase =
            if self.compaction.interrupted || self.compaction.phase.is_in_flight() {
                Some(self.compaction.phase)
            } else {
                None
            };

        let derived_cache_cleared = self.derived_cache.len();
        self.derived_cache.clear();

        if interrupted_phase.is_some() {
            self.record_gap(None, GapReason::CompactionInterrupted, now_tick);
        }

        let compaction = self.compact(now_tick);
        let audit_link_id = self.append_internal_audit_link(
            AuditObligationKind::RebootRecovered,
            None,
            now_tick,
            "Continuum retention state reconciled cleanly after reboot.",
        );

        RebootRecoveryReport {
            recovered_from_interrupted_phase: interrupted_phase,
            derived_cache_cleared,
            compaction,
            audit_link_id,
        }
    }

    fn phase_evict_expired(&mut self, now_tick: u64) -> (usize, usize) {
        let max_age = self.policy.max_age_ticks;
        let mut expired_seqs = Vec::new();
        self.journal.retain(|entry| {
            let expired = now_tick.saturating_sub(entry.tick) > max_age;
            if expired {
                expired_seqs.push(entry.seq);
            }
            !expired
        });
        for seq in &expired_seqs {
            self.scrub_cache_for_journal_seq(*seq);
        }

        let expired_rev_ids: Vec<String> = self
            .pinned_revisions
            .iter()
            .filter(|(_, pin)| {
                now_tick >= pin.expires_at_tick
                    || now_tick.saturating_sub(pin.pinned_at_tick) > max_age
            })
            .map(|(rev_id, _)| rev_id.clone())
            .collect();

        let mut recorded_any_gap = false;
        for rev_id in &expired_rev_ids {
            if let Some(pin) = self.pinned_revisions.remove(rev_id) {
                self.scrub_cache_for_revision(rev_id);
                for plan_id in pin.active_plan_ids {
                    if let Some(plan) = self.plans.get_mut(&plan_id)
                        && plan.state.holds_pins()
                    {
                        plan.state = RecoveryPlanState::Invalidated;
                        plan.coverage_loss = Some(CoverageLossReason::RequiredRevisionExpired);
                    }
                    self.release_plan_pin_refs(plan_id);
                    self.scrub_cache_for_plan(plan_id);
                    self.record_gap(Some(plan_id), GapReason::RevisionExpired, now_tick);
                    recorded_any_gap = true;
                }
            }
        }
        if (!expired_seqs.is_empty() || !expired_rev_ids.is_empty()) && !recorded_any_gap {
            self.record_gap(None, GapReason::RevisionExpired, now_tick);
        }

        (expired_seqs.len(), expired_rev_ids.len())
    }

    fn phase_release_abandoned_pins(&mut self, now_tick: u64) -> usize {
        // Expire active plans whose TTL has elapsed so their pin refs become abandoned.
        let expired_plans: Vec<u64> = self
            .plans
            .values()
            .filter(|p| p.state.holds_pins() && now_tick >= p.expires_at_tick)
            .map(|p| p.plan_id)
            .collect();
        for plan_id in expired_plans {
            if let Some(plan) = self.plans.get_mut(&plan_id) {
                plan.state = RecoveryPlanState::Expired;
            }
            self.release_plan_pin_refs(plan_id);
            self.scrub_cache_for_plan(plan_id);
        }

        // Defensively prune any plan_id that no longer holds pins.
        let active_plan_ids: Vec<u64> = self
            .plans
            .values()
            .filter(|p| p.state.holds_pins())
            .map(|p| p.plan_id)
            .collect();
        for pin in self.pinned_revisions.values_mut() {
            pin.active_plan_ids
                .retain(|pid| active_plan_ids.contains(pid));
        }

        let abandoned: Vec<String> = self
            .pinned_revisions
            .iter()
            .filter(|(_, pin)| pin.is_abandoned())
            .map(|(rev_id, _)| rev_id.clone())
            .collect();
        for rev_id in &abandoned {
            self.pinned_revisions.remove(rev_id);
            self.scrub_cache_for_revision(rev_id);
        }
        abandoned.len()
    }

    fn phase_trim_quota(&mut self, now_tick: u64) -> (usize, usize) {
        let mut journal_trimmed = 0usize;
        while self.retained_journal_bytes() > self.policy.max_journal_bytes {
            if let Some(evicted) = self.journal.pop_front() {
                journal_trimmed += 1;
                self.scrub_cache_for_journal_seq(evicted.seq);
            } else {
                break;
            }
        }
        if journal_trimmed > 0 {
            self.record_gap(None, GapReason::QuotaEvicted, now_tick);
        }

        let mut pins_trimmed = 0usize;
        while self.retained_pinned_bytes() > self.policy.max_pinned_bytes {
            // Prefer abandoned pins first; if hard quota still exceeds limit, evict oldest active pin.
            let candidate = self
                .pinned_revisions
                .iter()
                .filter(|(_, p)| p.is_abandoned())
                .min_by_key(|(id, p)| (p.pinned_at_tick, (*id).clone()))
                .or_else(|| {
                    self.pinned_revisions
                        .iter()
                        .min_by_key(|(id, p)| (p.pinned_at_tick, (*id).clone()))
                })
                .map(|(id, _)| id.clone());

            let Some(rev_id) = candidate else {
                break;
            };
            if let Some(evicted_pin) = self.pinned_revisions.remove(&rev_id) {
                pins_trimmed += 1;
                self.scrub_cache_for_revision(&rev_id);
                if evicted_pin.active_plan_ids.is_empty() {
                    self.record_gap(None, GapReason::QuotaEvicted, now_tick);
                } else {
                    for plan_id in evicted_pin.active_plan_ids {
                        if let Some(plan) = self.plans.get_mut(&plan_id)
                            && plan.state.holds_pins()
                        {
                            plan.state = RecoveryPlanState::Invalidated;
                            plan.coverage_loss =
                                Some(CoverageLossReason::RequiredRevisionQuotaEvicted);
                        }
                        self.release_plan_pin_refs(plan_id);
                        self.scrub_cache_for_plan(plan_id);
                        self.record_gap(Some(plan_id), GapReason::QuotaEvicted, now_tick);
                    }
                }
            }
        }

        (journal_trimmed, pins_trimmed)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_compaction_report(
        &self,
        generation: u64,
        completed: bool,
        expired_journal_evicted: usize,
        expired_pins_evicted: usize,
        abandoned_pins_released: usize,
        quota_journal_trimmed: usize,
        quota_pins_trimmed: usize,
        audit_link_id: Option<u64>,
    ) -> CompactionReport {
        CompactionReport {
            generation,
            completed,
            phase: self.compaction.phase,
            expired_journal_evicted,
            expired_pins_evicted,
            abandoned_pins_released,
            quota_journal_trimmed,
            quota_pins_trimmed,
            retained_journal_bytes: self.retained_journal_bytes(),
            retained_pinned_bytes: self.retained_pinned_bytes(),
            audit_link_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use rustic_crypto::sha256;

    use crate::continuum_privacy::{
        CallerAuthView, CaptureEventInput, CaptureOutcome, CaptureSourceKind,
        ContinuumPrivacyPolicy, ContinuumPrivacyStore, CoverageLossReason, ExclusionReason,
        JournalOpKind, NewRecoveryPlanParams, PinRevisionRequest, PrivacyError,
        PromotionCheckResult,
    };

    fn sample_capture(path: &str, rev: &str, tick: u64) -> CaptureEventInput {
        CaptureEventInput {
            source_kind: CaptureSourceKind::WorkspaceFile,
            path: String::from(path),
            revision_id: String::from(rev),
            content_digest: sha256(rev.as_bytes()),
            operation: JournalOpKind::Modify,
            tick,
            causal_parent_seq: None,
            audit_seq: Some(tick),
            metadata_note: String::from("unit edit"),
            content_probe: None,
        }
    }

    fn sample_pin(rev: &str, scope: &str, bytes: usize, exp: u64) -> PinRevisionRequest {
        PinRevisionRequest {
            revision_id: String::from(rev),
            scope_path: String::from(scope),
            content_digest: sha256(rev.as_bytes()),
            pinned_bytes: bytes,
            expires_at_tick: exp,
        }
    }

    #[test]
    fn shared_pin_refcount_age_expiry_revocation_persistence_and_wildcard_caller_rejection() {
        let policy = ContinuumPrivacyPolicy::new(
            "space-delta",
            vec![String::from("/work/team"), String::from("/work/sensitive")],
            vec![],
            4096,
            4096,
            300,
        )
        .unwrap();
        let mut store = ContinuumPrivacyStore::new(policy).unwrap();

        // Shared pin across Plan 10 and Plan 11.
        store
            .create_recovery_plan(
                NewRecoveryPlanParams {
                    plan_id: 10,
                    label: String::from("plan-a"),
                    source_scopes: vec![String::from("/work/team")],
                    required_revisions: vec![sample_pin(
                        "rev-shared",
                        "/work/team/core.rs",
                        256,
                        1000,
                    )],
                    expires_at_tick: 1000,
                },
                100,
            )
            .unwrap();
        store
            .create_recovery_plan(
                NewRecoveryPlanParams {
                    plan_id: 11,
                    label: String::from("plan-b"),
                    source_scopes: vec![String::from("/work/team")],
                    required_revisions: vec![],
                    expires_at_tick: 1000,
                },
                105,
            )
            .unwrap();
        store
            .pin_revision_for_plan(
                11,
                sample_pin("rev-shared", "/work/team/core.rs", 256, 1000),
                106,
            )
            .unwrap();

        // Completing Plan 10 drops refcount 2 -> 1; compaction preserves `rev-shared`.
        store.complete_plan(10, 120).unwrap();
        assert_eq!(store.abandoned_pin_count(), 0);
        assert_eq!(store.compact(125).abandoned_pins_released, 0);
        assert_eq!(store.pinned_revision_count(), 1);

        // Non-admin wildcard `/` caller scope fails closed (`ADR-0002`).
        let wildcard_caller = CallerAuthView::scoped("space-delta", vec![String::from("/")]);
        assert!(matches!(
            store.check_promotion(11, &wildcard_caller, 130),
            PromotionCheckResult::Rejected {
                plan_id: 11,
                reason: CoverageLossReason::CallerUnauthorized,
                ..
            }
        ));

        // Cancelling Plan 11 abandons `rev-shared` -> compaction frees it cleanly.
        store.cancel_plan(11, 135).unwrap();
        assert_eq!(store.abandoned_pin_count(), 1);
        assert_eq!(store.compact(140).abandoned_pins_released, 1);
        assert_eq!(store.pinned_revision_count(), 0);

        // Age-based eviction past `max_age_ticks = 300` evicts old entry while retaining fresh.
        assert!(matches!(
            store.record_capture(sample_capture("/work/team/old.rs", "rev-old", 150)),
            CaptureOutcome::Recorded { .. }
        ));
        assert!(matches!(
            store.record_capture(sample_capture("/work/team/fresh.rs", "rev-fresh", 480)),
            CaptureOutcome::Recorded { .. }
        ));
        assert_eq!(store.compact(500).expired_journal_evicted, 1);
        assert_eq!(store.journal_entry_count(), 1);

        // Revocation survives reboot (`ADR-0002` zero-revival guarantee).
        store.on_source_revoked("/work/sensitive", 510);
        let _reboot = store.recover_after_reboot(520);
        assert!(matches!(
            store.record_capture(sample_capture("/work/sensitive/secret.txt", "rev-s1", 525)),
            CaptureOutcome::Excluded {
                reason: ExclusionReason::SourceRevoked,
                ..
            }
        ));
        assert_eq!(
            store
                .create_recovery_plan(
                    NewRecoveryPlanParams {
                        plan_id: 99,
                        label: String::from("revived-attempt"),
                        source_scopes: vec![String::from("/work/sensitive")],
                        required_revisions: vec![],
                        expires_at_tick: 900,
                    },
                    530,
                )
                .unwrap_err(),
            PrivacyError::ExcludedOrRevokedTarget
        );

        // Tiny quota triggers `CaptureOutcome::QuotaSkipped` with explicit `EvidenceGap`.
        store.update_quotas(32, 32, 540);
        assert!(matches!(
            store.record_capture(sample_capture("/work/team/too_big.rs", "rev-tiny", 545)),
            CaptureOutcome::QuotaSkipped { .. }
        ));
    }
}
