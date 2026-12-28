// SPDX-License-Identifier: Apache-2.0
//! Current authorization enforcement ([`CallerAuthView`]), immediate revocation invalidation
//! (`on_source_revoked`), revision expiration (`on_revision_expired`), and non-leaking
//! redacted diagnostic exports (`export_redacted_diagnostics`).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::normalize_workspace_path;

use crate::mission::path_within_scope;

use super::compaction::CompactionPhase;
use super::policy::{is_hard_excluded_path, redact_continuum_text};
use super::store::{ContinuumPrivacyStore, scopes_overlap};
use super::{
    AuditObligationKind, AuditObligationLink, CONTINUUM_PRIVACY_SCHEMA_VERSION, CoverageLossReason,
    EvidenceGap, GapReason, JournalOpKind, PrivacyError, PromotionCheckResult, RecoveryPlanState,
};

/// Current caller authorization context enforced on graph traversal, UI listings,
/// derived cache lookups, recovery plan promotion, and diagnostic exports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerAuthView {
    pub space_id: String,
    pub authorized_scopes: Vec<String>,
    pub is_admin: bool,
}

impl CallerAuthView {
    /// Creates a scoped non-admin caller view for `space_id`.
    pub fn scoped(space_id: impl Into<String>, authorized_scopes: Vec<String>) -> Self {
        Self {
            space_id: space_id.into(),
            authorized_scopes,
            is_admin: false,
        }
    }

    /// Creates an admin caller view for `space_id` (still bound to `space_id` and non-excluded paths).
    pub fn admin(space_id: impl Into<String>, authorized_scopes: Vec<String>) -> Self {
        Self {
            space_id: space_id.into(),
            authorized_scopes,
            is_admin: true,
        }
    }

    /// Returns `true` iff `self` is currently authorized to observe `norm_path` in `space_id`.
    pub(crate) fn authorizes_path(
        &self,
        space_id: &str,
        norm_path: &str,
        revoked_scopes: &BTreeSet<String>,
    ) -> bool {
        if self.space_id != space_id {
            return false;
        }
        if is_hard_excluded_path(norm_path).is_some() {
            return false;
        }
        if revoked_scopes
            .iter()
            .any(|rev| path_within_scope(norm_path, rev))
        {
            return false;
        }
        if self.is_admin && self.authorized_scopes.is_empty() {
            return true;
        }
        self.authorized_scopes.iter().any(|raw| {
            normalize_workspace_path(raw)
                .ok()
                .is_some_and(|scope| scope != "/" && path_within_scope(norm_path, &scope))
        })
    }
}

/// Authorized, redacted UI listing entry derived from Plane 1 [`super::JournalEntry`].
///
/// `causal_parent_seq` is scrubbed to `None` whenever the parent entry is unauthorized or revoked
/// so listings never reveal hidden relationships.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalViewEntry {
    pub seq: u64,
    pub object_ref: String,
    pub path: String,
    pub revision_id: String,
    pub operation: JournalOpKind,
    pub tick: u64,
    pub causal_parent_seq: Option<u64>,
    pub metadata_note: String,
}

/// Authorized node yielded by causal graph traversal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalGraphNode {
    pub seq: u64,
    pub object_ref: String,
    pub path: String,
    pub revision_id: String,
    pub tick: u64,
    pub parent_seq: Option<u64>,
}

/// Authorized, redacted lookup view of a derived cache entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedCacheView {
    pub cache_key: String,
    pub plan_id: Option<u64>,
    pub summary: String,
    pub created_tick: u64,
}

/// Authorized, redacted view of a Plane 2 [`super::PinnedRevision`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRevisionView {
    pub revision_id: String,
    pub scope_path: String,
    pub pinned_bytes: usize,
    pub ref_count: usize,
    pub expires_at_tick: u64,
}

/// Result of [`ContinuumPrivacyStore::on_source_revoked`].
///
/// Intentionally omits the revoked path, hidden record counts, and graph relationships
/// from `opaque_explanation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationInvalidationReport {
    pub invalidated_plan_ids: Vec<u64>,
    pub cache_invalidated: bool,
    pub audit_link_id: u64,
    pub opaque_explanation: String,
}

/// Result of [`ContinuumPrivacyStore::on_revision_expired`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionExpirationReport {
    pub affected_plan_ids: Vec<u64>,
    pub gap_ids: Vec<u64>,
    pub audit_link_id: u64,
    pub opaque_explanation: String,
}

/// Redacted diagnostic bundle scoped to the caller's current authorization.
///
/// Non-admin callers receive only their own authorized visible records and visible byte sums,
/// never global cross-scope counts or restricted paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedDiagnosticsExport {
    pub schema_version: String,
    pub space_id: String,
    pub capture_enabled: bool,
    pub independent_of_agent_memory: bool,
    pub compaction_phase: CompactionPhase,
    pub visible_journal_entries: Vec<JournalViewEntry>,
    pub visible_pinned_revisions: Vec<PinnedRevisionView>,
    pub visible_evidence_gaps: Vec<EvidenceGap>,
    pub audit_obligation_links: Vec<AuditObligationLink>,
    pub visible_journal_bytes: usize,
    pub space_retained_journal_bytes: Option<usize>,
    pub space_retained_pinned_bytes: Option<usize>,
    pub rendered_text: String,
}

impl ContinuumPrivacyStore {
    /// Returns authorized, redacted UI listing entries for `caller`.
    pub fn list_ui_entries(
        &self,
        caller: &CallerAuthView,
    ) -> Result<Vec<JournalViewEntry>, PrivacyError> {
        self.ensure_caller_space(caller)?;
        let authorized_seqs = self.authorized_journal_seq_set(caller);
        let markers = &self.policy.synthetic_secret_markers;

        let mut out = Vec::new();
        for entry in &self.journal {
            if !authorized_seqs.contains(&entry.seq) {
                continue;
            }
            let safe_parent = entry
                .causal_parent_seq
                .filter(|p| authorized_seqs.contains(p));
            out.push(JournalViewEntry {
                seq: entry.seq,
                object_ref: entry.object_ref.clone(),
                path: redact_continuum_text(&entry.path, markers),
                revision_id: redact_continuum_text(&entry.revision_id, markers),
                operation: entry.operation,
                tick: entry.tick,
                causal_parent_seq: safe_parent,
                metadata_note: redact_continuum_text(&entry.metadata_note, markers),
            });
        }
        Ok(out)
    }

    /// Walks causal ancestry starting at `start_seq`, stopping cleanly at any authorization
    /// or revocation boundary without exposing restricted nodes or relationships.
    pub fn traverse_causal_graph(
        &self,
        caller: &CallerAuthView,
        start_seq: u64,
        max_depth: usize,
    ) -> Result<Vec<CausalGraphNode>, PrivacyError> {
        self.ensure_caller_space(caller)?;
        let authorized_seqs = self.authorized_journal_seq_set(caller);
        let markers = &self.policy.synthetic_secret_markers;

        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut current = Some(start_seq);

        while let Some(seq) = current {
            if out.len() >= max_depth || !visited.insert(seq) || !authorized_seqs.contains(&seq) {
                break;
            }
            let Some(entry) = self.journal.iter().find(|e| e.seq == seq) else {
                break;
            };
            let next_parent = entry
                .causal_parent_seq
                .filter(|p| authorized_seqs.contains(p));
            out.push(CausalGraphNode {
                seq: entry.seq,
                object_ref: entry.object_ref.clone(),
                path: redact_continuum_text(&entry.path, markers),
                revision_id: redact_continuum_text(&entry.revision_id, markers),
                tick: entry.tick,
                parent_seq: next_parent,
            });
            current = next_parent;
        }
        Ok(out)
    }

    /// Looks up an ephemeral derived cache record only if `caller` is currently authorized for
    /// EVERY source scope bound to that cache entry and none have been revoked.
    pub fn lookup_derived_cache(
        &self,
        caller: &CallerAuthView,
        cache_key: &str,
    ) -> Result<Option<DerivedCacheView>, PrivacyError> {
        self.ensure_caller_space(caller)?;
        let Some(entry) = self.derived_cache.get(cache_key) else {
            return Ok(None);
        };

        let all_scopes_authorized = entry.source_scopes.iter().all(|scope| {
            caller.authorizes_path(&self.policy.space_id, scope, &self.revoked_scopes)
        });
        if !all_scopes_authorized {
            return Ok(None);
        }

        if let Some(pid) = entry.plan_id {
            let Some(plan) = self.plans.get(&pid) else {
                return Ok(None);
            };
            if !plan.state.holds_pins() || plan.coverage_loss.is_some() {
                return Ok(None);
            }
        }

        Ok(Some(DerivedCacheView {
            cache_key: entry.cache_key.clone(),
            plan_id: entry.plan_id,
            summary: redact_continuum_text(&entry.summary, &self.policy.synthetic_secret_markers),
            created_tick: entry.created_tick,
        }))
    }

    /// Immediately revokes authorization for `source_scope`:
    /// - Records `source_scope` in `revoked_scopes` (persists across reboot; never revives).
    /// - Immediately invalidates affected active recovery plans and scrubs revoked scope paths.
    /// - Immediately evicts affected derived cache entries.
    /// - Records an explicit [`EvidenceGap`] (`GapReason::SourceRevoked`) and an immutable
    ///   Plane 3 [`AuditObligationLink`] with zero leakage of restricted paths, relationships,
    ///   or hidden record counts.
    pub fn on_source_revoked(
        &mut self,
        source_scope: &str,
        now_tick: u64,
    ) -> RevocationInvalidationReport {
        let norm_revoked = normalize_workspace_path(source_scope).ok();
        let mut invalidated_plan_ids = Vec::new();
        let mut cache_invalidated = false;

        if let Some(ref revoked) = norm_revoked {
            self.revoked_scopes.insert(revoked.clone());

            let before_cache = self.derived_cache.len();
            self.derived_cache.retain(|_, entry| {
                !entry
                    .source_scopes
                    .iter()
                    .any(|s| scopes_overlap(s, revoked))
            });
            cache_invalidated = self.derived_cache.len() < before_cache;

            let affected: Vec<u64> = self
                .plans
                .values()
                .filter(|plan| {
                    plan.state.holds_pins()
                        && (plan
                            .source_scopes
                            .iter()
                            .any(|s| scopes_overlap(s, revoked))
                            || plan.required_revisions.iter().any(|rev_id| {
                                self.pinned_revisions
                                    .get(rev_id)
                                    .is_some_and(|p| scopes_overlap(&p.scope_path, revoked))
                            }))
                })
                .map(|p| p.plan_id)
                .collect();

            for plan_id in affected {
                if let Some(plan) = self.plans.get_mut(&plan_id) {
                    plan.state = RecoveryPlanState::Invalidated;
                    plan.coverage_loss = Some(CoverageLossReason::SourceRevoked);
                    // Scrub revoked paths from the plan so inspecting it later never leaks them.
                    plan.source_scopes.retain(|s| !scopes_overlap(s, revoked));
                    plan.required_revisions.retain(|rev_id| {
                        !self
                            .pinned_revisions
                            .get(rev_id)
                            .is_some_and(|p| scopes_overlap(&p.scope_path, revoked))
                    });
                }
                self.release_plan_pin_refs(plan_id);
                let prev_cache = self.derived_cache.len();
                self.scrub_cache_for_plan(plan_id);
                if self.derived_cache.len() < prev_cache {
                    cache_invalidated = true;
                }
                self.record_gap(Some(plan_id), GapReason::SourceRevoked, now_tick);
                invalidated_plan_ids.push(plan_id);
            }
        }

        let audit_link_id = self.append_internal_audit_link(
            AuditObligationKind::SourceRevoked,
            None,
            now_tick,
            "Source authorization revoked; dependent preview state invalidated.",
        );

        RevocationInvalidationReport {
            invalidated_plan_ids,
            cache_invalidated,
            audit_link_id,
            opaque_explanation: String::from(
                CoverageLossReason::SourceRevoked.opaque_explanation(),
            ),
        }
    }

    /// Expires `revision_id`, freeing its Plane 2 pin, invalidating derived caches, recording
    /// explicit [`EvidenceGap`] (`GapReason::RevisionExpired`), and refusing affected promotions
    /// with [`CoverageLossReason::RequiredRevisionExpired`].
    pub fn on_revision_expired(
        &mut self,
        revision_id: &str,
        now_tick: u64,
    ) -> RevisionExpirationReport {
        self.pinned_revisions.remove(revision_id);
        self.scrub_cache_for_revision(revision_id);

        let affected: Vec<u64> = self
            .plans
            .values()
            .filter(|plan| {
                plan.state.holds_pins() && plan.required_revisions.iter().any(|r| r == revision_id)
            })
            .map(|p| p.plan_id)
            .collect();

        let mut gap_ids = Vec::new();
        if affected.is_empty() {
            gap_ids.push(self.record_gap(None, GapReason::RevisionExpired, now_tick));
        } else {
            for &plan_id in &affected {
                if let Some(plan) = self.plans.get_mut(&plan_id) {
                    plan.state = RecoveryPlanState::Invalidated;
                    plan.coverage_loss = Some(CoverageLossReason::RequiredRevisionExpired);
                }
                self.release_plan_pin_refs(plan_id);
                self.scrub_cache_for_plan(plan_id);
                gap_ids.push(self.record_gap(Some(plan_id), GapReason::RevisionExpired, now_tick));
            }
        }

        let audit_link_id = self.append_internal_audit_link(
            AuditObligationKind::RevisionExpired,
            affected.first().copied(),
            now_tick,
            "Historical revision expired; affected recovery plans invalidated.",
        );

        RevisionExpirationReport {
            affected_plan_ids: affected,
            gap_ids,
            audit_link_id,
            opaque_explanation: String::from(
                CoverageLossReason::RequiredRevisionExpired.opaque_explanation(),
            ),
        }
    }

    /// Evaluates whether `plan_id` may be promoted under `caller`'s current authorization,
    /// active revocation state, compaction state, and retained Plane 2 pinned revisions.
    pub fn check_promotion(
        &self,
        plan_id: u64,
        caller: &CallerAuthView,
        now_tick: u64,
    ) -> PromotionCheckResult {
        if caller.space_id != self.policy.space_id {
            return reject_promotion(plan_id, CoverageLossReason::CallerUnauthorized);
        }
        if self.compaction.interrupted {
            return reject_promotion(plan_id, CoverageLossReason::CompactionRecoveryPending);
        }
        let Some(plan) = self.plans.get(&plan_id) else {
            return reject_promotion(plan_id, CoverageLossReason::PlanNotActive);
        };
        if let Some(loss) = plan.coverage_loss {
            return reject_promotion(plan_id, loss);
        }
        if !plan.state.holds_pins() || now_tick >= plan.expires_at_tick {
            return reject_promotion(plan_id, CoverageLossReason::PlanNotActive);
        }

        // Enforce current caller authorization on every source scope of the plan.
        for scope in &plan.source_scopes {
            if self
                .revoked_scopes
                .iter()
                .any(|rev| scopes_overlap(scope, rev))
            {
                return reject_promotion(plan_id, CoverageLossReason::SourceRevoked);
            }
            if !caller.authorizes_path(&self.policy.space_id, scope, &self.revoked_scopes) {
                return reject_promotion(plan_id, CoverageLossReason::CallerUnauthorized);
            }
        }

        // Verify every required revision is still retained, unrevoked, and unexpired.
        for rev_id in &plan.required_revisions {
            let Some(pin) = self.pinned_revisions.get(rev_id) else {
                return reject_promotion(plan_id, CoverageLossReason::RequiredRevisionExpired);
            };
            if self
                .revoked_scopes
                .iter()
                .any(|rev| scopes_overlap(&pin.scope_path, rev))
            {
                return reject_promotion(plan_id, CoverageLossReason::SourceRevoked);
            }
            if !caller.authorizes_path(&self.policy.space_id, &pin.scope_path, &self.revoked_scopes)
            {
                return reject_promotion(plan_id, CoverageLossReason::CallerUnauthorized);
            }
            if now_tick >= pin.expires_at_tick {
                return reject_promotion(plan_id, CoverageLossReason::RequiredRevisionExpired);
            }
        }

        PromotionCheckResult::Allowed {
            plan_id,
            verified_revisions: plan.required_revisions.len(),
        }
    }

    /// Promotes `plan_id` iff [`Self::check_promotion`] returns `Allowed`, releasing its
    /// Plane 2 pin references and recording an immutable Plane 3 `audit_chain` obligation link.
    pub fn promote_plan(
        &mut self,
        plan_id: u64,
        caller: &CallerAuthView,
        now_tick: u64,
    ) -> PromotionCheckResult {
        let result = self.check_promotion(plan_id, caller, now_tick);
        if matches!(result, PromotionCheckResult::Allowed { .. }) {
            if let Some(plan) = self.plans.get_mut(&plan_id) {
                plan.state = RecoveryPlanState::Promoted;
            }
            self.release_plan_pin_refs(plan_id);
            self.scrub_cache_for_plan(plan_id);
            self.append_internal_audit_link(
                AuditObligationKind::PlanPromoted,
                Some(plan_id),
                now_tick,
                "Recovery plan promoted after current-authorization verification.",
            );
        }
        result
    }

    /// Exports a versioned, strictly redacted, caller-scoped diagnostic bundle.
    pub fn export_redacted_diagnostics(
        &self,
        caller: &CallerAuthView,
    ) -> Result<RedactedDiagnosticsExport, PrivacyError> {
        self.ensure_caller_space(caller)?;
        let markers = &self.policy.synthetic_secret_markers;
        let visible_journal_entries = self.list_ui_entries(caller)?;

        let visible_journal_bytes: usize = self
            .journal
            .iter()
            .filter(|e| {
                caller.authorizes_path(&self.policy.space_id, &e.path, &self.revoked_scopes)
            })
            .fold(0usize, |acc, e| acc.saturating_add(e.estimated_bytes));

        let mut visible_pinned_revisions = Vec::new();
        for pin in self.pinned_revisions.values() {
            if caller.authorizes_path(&self.policy.space_id, &pin.scope_path, &self.revoked_scopes)
            {
                visible_pinned_revisions.push(PinnedRevisionView {
                    revision_id: redact_continuum_text(&pin.revision_id, markers),
                    scope_path: redact_continuum_text(&pin.scope_path, markers),
                    pinned_bytes: pin.pinned_bytes,
                    ref_count: pin.ref_count(),
                    expires_at_tick: pin.expires_at_tick,
                });
            }
        }

        let visible_plan_ids: BTreeSet<u64> = self
            .plans
            .values()
            .filter(|plan| {
                caller.is_admin
                    || (!plan.source_scopes.is_empty()
                        && plan.source_scopes.iter().all(|s| {
                            caller.authorizes_path(&self.policy.space_id, s, &self.revoked_scopes)
                        }))
            })
            .map(|p| p.plan_id)
            .collect();

        let visible_evidence_gaps: Vec<EvidenceGap> = self
            .evidence_gaps
            .iter()
            .filter(|g| match g.plan_id {
                None => true,
                Some(pid) => caller.is_admin || visible_plan_ids.contains(&pid),
            })
            .cloned()
            .collect();

        let audit_obligation_links: Vec<AuditObligationLink> = self
            .audit_links
            .iter()
            .filter(|link| {
                if caller.is_admin {
                    return true;
                }
                match link.plan_id {
                    Some(pid) => visible_plan_ids.contains(&pid),
                    None => matches!(
                        link.event_kind,
                        AuditObligationKind::PolicyUpdated
                            | AuditObligationKind::CaptureToggled
                            | AuditObligationKind::CompactionCompleted
                            | AuditObligationKind::RebootRecovered
                            | AuditObligationKind::ManualFileOp
                            | AuditObligationKind::ExternalAuditLink
                    ),
                }
            })
            .cloned()
            .collect();
        let space_retained_journal_bytes = caller.is_admin.then(|| self.retained_journal_bytes());
        let space_retained_pinned_bytes = caller.is_admin.then(|| self.retained_pinned_bytes());

        let mut text = String::new();
        let _ = writeln!(
            text,
            "schema_version={CONTINUUM_PRIVACY_SCHEMA_VERSION}\nspace_id={}\ncapture_enabled={}\nindependent_of_agent_memory={}\ncompaction_phase={}\nvisible_journal_bytes={visible_journal_bytes}",
            self.policy.space_id,
            self.policy.capture_enabled,
            self.policy.independent_of_agent_memory,
            self.compaction.phase.as_str(),
        );
        if let Some(jb) = space_retained_journal_bytes {
            let _ = writeln!(
                text,
                "space_retained_journal_bytes={jb}/{}",
                self.policy.max_journal_bytes
            );
        }
        if let Some(pb) = space_retained_pinned_bytes {
            let _ = writeln!(
                text,
                "space_retained_pinned_bytes={pb}/{}",
                self.policy.max_pinned_bytes
            );
        }
        for e in &visible_journal_entries {
            let _ = writeln!(
                text,
                "[journal #{}] obj={} op={} path={} rev={} tick={} note={}",
                e.seq,
                e.object_ref,
                e.operation.as_str(),
                e.path,
                e.revision_id,
                e.tick,
                e.metadata_note
            );
        }
        for p in &visible_pinned_revisions {
            let _ = writeln!(
                text,
                "[pin] rev={} scope={} bytes={} refs={} expires_tick={}",
                p.revision_id, p.scope_path, p.pinned_bytes, p.ref_count, p.expires_at_tick
            );
        }
        for g in &visible_evidence_gaps {
            let _ = writeln!(
                text,
                "[gap #{}] reason={} tick={} detail={}",
                g.gap_id,
                g.reason.as_str(),
                g.recorded_tick,
                g.opaque_detail
            );
        }
        for a in &audit_obligation_links {
            let _ = writeln!(
                text,
                "[audit_link #{}] audit_seq={} kind={} tick={} hash={} summary={}",
                a.link_id,
                a.audit_seq,
                a.event_kind.as_str(),
                a.tick,
                a.audit_entry_hash,
                a.opaque_summary
            );
        }

        let rendered_text = redact_continuum_text(&text, markers);
        Ok(RedactedDiagnosticsExport {
            schema_version: String::from(CONTINUUM_PRIVACY_SCHEMA_VERSION),
            space_id: self.policy.space_id.clone(),
            capture_enabled: self.policy.capture_enabled,
            independent_of_agent_memory: self.policy.independent_of_agent_memory,
            compaction_phase: self.compaction.phase,
            visible_journal_entries,
            visible_pinned_revisions,
            visible_evidence_gaps,
            audit_obligation_links,
            visible_journal_bytes,
            space_retained_journal_bytes,
            space_retained_pinned_bytes,
            rendered_text,
        })
    }

    fn ensure_caller_space(&self, caller: &CallerAuthView) -> Result<(), PrivacyError> {
        if caller.space_id != self.policy.space_id {
            return Err(PrivacyError::SpaceMismatch);
        }
        Ok(())
    }

    fn authorized_journal_seq_set(&self, caller: &CallerAuthView) -> BTreeSet<u64> {
        self.journal
            .iter()
            .filter(|e| {
                caller.authorizes_path(&self.policy.space_id, &e.path, &self.revoked_scopes)
            })
            .map(|e| e.seq)
            .collect()
    }
}

fn reject_promotion(plan_id: u64, reason: CoverageLossReason) -> PromotionCheckResult {
    PromotionCheckResult::Rejected {
        plan_id,
        reason,
        opaque_explanation: String::from(reason.opaque_explanation()),
    }
}
