// SPDX-License-Identifier: Apache-2.0
//! 3-plane Continuum privacy & retention store:
//! - Plane 1: Optional, quota-bounded minimal-metadata [`JournalEntry`] queue
//! - Plane 2: Reference-counted, quota-bounded [`PinnedRevision`] map
//! - Plane 3: Immutable, append-only [`AuditObligationLink`] references to `audit_chain`

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;

use crate::approval::hex_encode_digest;
use crate::context_deltas::compute_object_ref;
use crate::mission::{is_valid_sha256_hex, path_within_scope};

use super::compaction::{CompactionPhase, CompactionState};
use super::policy::{
    ContinuumPrivacyPolicy, contains_sensitive_marker, evaluate_capture_eligibility,
    execute_manual_file_op_allowed, is_hard_excluded_path, sanitize_metadata_note,
    validate_synthetic_marker,
};
use super::{
    AuditObligationKind, AuditObligationLink, CaptureSourceKind, EvidenceGap, ExclusionReason,
    GapReason, JOURNAL_ENTRY_OVERHEAD_BYTES, JournalEntry, JournalOpKind, LiveWorkspaceFile,
    MAX_EVIDENCE_GAPS, MAX_SCOPES_PER_POLICY, MAX_SYNTHETIC_MARKERS, ManualFileOpKind,
    PINNED_REVISION_OVERHEAD_BYTES, PinnedRevision, PrivacyError, RecoveryPlan, RecoveryPlanState,
};

/// Input metadata submitted for optional Plane 1 Continuum journaling.
///
/// `content_probe` is inspected exclusively for secret/synthetic marker rejection and is
/// NEVER persisted into [`JournalEntry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureEventInput {
    pub source_kind: CaptureSourceKind,
    pub path: String,
    pub revision_id: String,
    pub content_digest: [u8; 32],
    pub operation: JournalOpKind,
    pub tick: u64,
    pub causal_parent_seq: Option<u64>,
    pub audit_seq: Option<u64>,
    pub metadata_note: String,
    pub content_probe: Option<String>,
}

/// Result of attempting to journal a candidate event into Plane 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptureOutcome {
    Recorded {
        seq: u64,
        estimated_bytes: usize,
        evicted_for_quota: usize,
    },
    Excluded {
        reason: ExclusionReason,
        opaque_message: &'static str,
    },
    QuotaSkipped {
        gap_id: u64,
        opaque_message: &'static str,
    },
}

/// Request to execute a manual owner file operation directly on live workspace state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualFileOpRequest {
    pub op: ManualFileOpKind,
    pub path: String,
    pub target_path: Option<String>,
    pub revision_id: String,
    pub content_digest: [u8; 32],
    pub size_bytes: usize,
    pub audit_seq: Option<u64>,
    pub metadata_note: String,
}

/// Outcome of a manual owner file operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualFileOpReceipt {
    pub allowed: bool,
    pub journal_seq: Option<u64>,
    pub audit_link_id: u64,
}

/// Descriptor for creating a new active [`RecoveryPlan`] and pinning its required revisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRecoveryPlanParams {
    pub plan_id: u64,
    pub label: String,
    pub source_scopes: Vec<String>,
    pub required_revisions: Vec<PinRevisionRequest>,
    pub expires_at_tick: u64,
}

/// Revision metadata pinned into Plane 2 for an active [`RecoveryPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRevisionRequest {
    pub revision_id: String,
    pub scope_path: String,
    pub content_digest: [u8; 32],
    pub pinned_bytes: usize,
    pub expires_at_tick: u64,
}

/// Input for storing an ephemeral derived cache entry bound to scopes and optional plan/revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedCacheInput {
    pub cache_key: String,
    pub plan_id: Option<u64>,
    pub source_scopes: Vec<String>,
    pub revision_ids: Vec<String>,
    pub journal_seqs: Vec<u64>,
    pub summary: String,
    pub created_tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DerivedCacheEntry {
    pub cache_key: String,
    pub plan_id: Option<u64>,
    pub source_scopes: Vec<String>,
    pub revision_ids: Vec<String>,
    pub journal_seqs: Vec<u64>,
    pub summary: String,
    pub created_tick: u64,
}

/// Per-space Continuum privacy, 3-plane retention, revocation, and crash-recovery engine.
#[derive(Clone, Debug)]
pub struct ContinuumPrivacyStore {
    pub(crate) policy: ContinuumPrivacyPolicy,
    pub(crate) journal: VecDeque<JournalEntry>,
    pub(crate) pinned_revisions: BTreeMap<String, PinnedRevision>,
    pub(crate) audit_links: Vec<AuditObligationLink>,
    pub(crate) plans: BTreeMap<u64, RecoveryPlan>,
    pub(crate) derived_cache: BTreeMap<String, DerivedCacheEntry>,
    pub(crate) evidence_gaps: Vec<EvidenceGap>,
    pub(crate) revoked_scopes: BTreeSet<String>,
    pub(crate) live_files: BTreeMap<String, LiveWorkspaceFile>,
    pub(crate) compaction: CompactionState,
    pub(crate) next_journal_seq: u64,
    pub(crate) next_audit_link_id: u64,
    pub(crate) next_audit_chain_seq: u64,
    pub(crate) next_gap_id: u64,
}

impl ContinuumPrivacyStore {
    /// Initializes a per-space Continuum store from a validated [`ContinuumPrivacyPolicy`].
    pub fn new(policy: ContinuumPrivacyPolicy) -> Result<Self, PrivacyError> {
        let validated = policy.validated()?;
        Ok(Self {
            policy: validated,
            journal: VecDeque::new(),
            pinned_revisions: BTreeMap::new(),
            audit_links: Vec::new(),
            plans: BTreeMap::new(),
            derived_cache: BTreeMap::new(),
            evidence_gaps: Vec::new(),
            revoked_scopes: BTreeSet::new(),
            live_files: BTreeMap::new(),
            compaction: CompactionState::new(),
            next_journal_seq: 1,
            next_audit_link_id: 1,
            next_audit_chain_seq: 1,
            next_gap_id: 1,
        })
    }

    pub fn policy(&self) -> &ContinuumPrivacyPolicy {
        &self.policy
    }

    /// Toggles optional Plane 1 capture for this space without affecting manual file ops
    /// or deleting required Plane 3 `audit_chain` links.
    pub fn set_capture_enabled(&mut self, enabled: bool, now_tick: u64) -> u64 {
        self.policy.capture_enabled = enabled;
        if !enabled {
            self.record_gap(None, GapReason::CaptureDisabled, now_tick);
        }
        let summary = if enabled {
            "Continuum space capture enabled."
        } else {
            "Continuum space capture disabled; manual file operations remain enabled."
        };
        self.append_internal_audit_link(
            AuditObligationKind::CaptureToggled,
            None,
            now_tick,
            summary,
        )
    }

    /// Updates quota bounds; subsequent compaction trims retained journal/pins deterministically.
    pub fn update_quotas(
        &mut self,
        max_journal_bytes: usize,
        max_pinned_bytes: usize,
        now_tick: u64,
    ) -> u64 {
        self.policy.max_journal_bytes = max_journal_bytes;
        self.policy.max_pinned_bytes = max_pinned_bytes;
        self.append_internal_audit_link(
            AuditObligationKind::PolicyUpdated,
            None,
            now_tick,
            "Continuum space retention quotas updated.",
        )
    }

    /// Adds a user-excluded scope and immediately scrubs matching Plane 1 journal and cache records.
    pub fn add_excluded_scope(&mut self, scope: &str, now_tick: u64) -> Result<u64, PrivacyError> {
        let norm = normalize_workspace_path(scope).map_err(|_| PrivacyError::InvalidScope)?;
        if self.policy.excluded_scopes.len() >= MAX_SCOPES_PER_POLICY {
            return Err(PrivacyError::TooManyScopes);
        }
        if !self.policy.excluded_scopes.iter().any(|s| s == &norm) {
            self.policy.excluded_scopes.push(norm.clone());
        }
        self.journal
            .retain(|entry| !path_within_scope(&entry.path, &norm));
        self.derived_cache
            .retain(|_, entry| !entry.source_scopes.iter().any(|s| scopes_overlap(s, &norm)));
        Ok(self.append_internal_audit_link(
            AuditObligationKind::PolicyUpdated,
            None,
            now_tick,
            "Continuum space exclusion list updated.",
        ))
    }

    /// Registers an additional synthetic secret marker to exclude and redact.
    pub fn add_synthetic_marker(&mut self, marker: &str) -> Result<(), PrivacyError> {
        validate_synthetic_marker(marker)?;
        if self.policy.synthetic_secret_markers.len() >= MAX_SYNTHETIC_MARKERS {
            return Err(PrivacyError::TooManySyntheticMarkers);
        }
        if !self
            .policy
            .synthetic_secret_markers
            .iter()
            .any(|m| m == marker)
        {
            self.policy
                .synthetic_secret_markers
                .push(String::from(marker));
        }
        Ok(())
    }

    /// Registers an existing live workspace file strictly outside Continuum's 3 recovery planes.
    pub fn register_live_file(
        &mut self,
        path: &str,
        revision_id: &str,
        content_digest: [u8; 32],
        size_bytes: usize,
        updated_tick: u64,
    ) -> Result<(), PrivacyError> {
        let norm = normalize_workspace_path(path).map_err(|_| PrivacyError::InvalidPath)?;
        let rev = validate_revision_id(revision_id)?;
        self.live_files.insert(
            norm.clone(),
            LiveWorkspaceFile {
                path: norm,
                revision_id: rev,
                content_digest,
                size_bytes,
                updated_tick,
            },
        );
        Ok(())
    }

    pub fn live_file(&self, path: &str) -> Option<&LiveWorkspaceFile> {
        let norm = normalize_workspace_path(path).ok()?;
        self.live_files.get(&norm)
    }

    pub fn live_files(&self) -> &BTreeMap<String, LiveWorkspaceFile> {
        &self.live_files
    }

    /// Executes a manual owner file operation, which ALWAYS remains available even when
    /// `capture_enabled == false`, updating live workspace state, appending an immutable
    /// Plane 3 audit obligation link, and journaling to Plane 1 ONLY if capture is enabled
    /// and the path passes all privacy exclusions.
    pub fn execute_manual_file_op(
        &mut self,
        req: ManualFileOpRequest,
        now_tick: u64,
    ) -> Result<ManualFileOpReceipt, PrivacyError> {
        let allowed = execute_manual_file_op_allowed(&self.policy, req.op);
        debug_assert!(allowed);

        let norm_path =
            normalize_workspace_path(&req.path).map_err(|_| PrivacyError::InvalidPath)?;
        let rev = validate_revision_id(&req.revision_id)?;
        let mut effective_path = norm_path.clone();

        match req.op {
            ManualFileOpKind::Read => {}
            ManualFileOpKind::Create
            | ManualFileOpKind::Write
            | ManualFileOpKind::ManualRestore => {
                self.live_files.insert(
                    norm_path.clone(),
                    LiveWorkspaceFile {
                        path: norm_path,
                        revision_id: rev.clone(),
                        content_digest: req.content_digest,
                        size_bytes: req.size_bytes,
                        updated_tick: now_tick,
                    },
                );
            }
            ManualFileOpKind::Rename => {
                let raw_dst = req
                    .target_path
                    .as_deref()
                    .ok_or(PrivacyError::InvalidPath)?;
                let norm_dst =
                    normalize_workspace_path(raw_dst).map_err(|_| PrivacyError::InvalidPath)?;
                self.live_files.remove(&norm_path);
                self.live_files.insert(
                    norm_dst.clone(),
                    LiveWorkspaceFile {
                        path: norm_dst.clone(),
                        revision_id: rev.clone(),
                        content_digest: req.content_digest,
                        size_bytes: req.size_bytes,
                        updated_tick: now_tick,
                    },
                );
                effective_path = norm_dst;
            }
            ManualFileOpKind::Copy => {
                let raw_dst = req
                    .target_path
                    .as_deref()
                    .ok_or(PrivacyError::InvalidPath)?;
                let norm_dst =
                    normalize_workspace_path(raw_dst).map_err(|_| PrivacyError::InvalidPath)?;
                self.live_files.insert(
                    norm_dst.clone(),
                    LiveWorkspaceFile {
                        path: norm_dst.clone(),
                        revision_id: rev.clone(),
                        content_digest: req.content_digest,
                        size_bytes: req.size_bytes,
                        updated_tick: now_tick,
                    },
                );
                effective_path = norm_dst;
            }
            ManualFileOpKind::Delete => {
                self.live_files.remove(&norm_path);
            }
        }

        let audit_link_id = self.append_internal_audit_link(
            AuditObligationKind::ManualFileOp,
            None,
            now_tick,
            "Manual owner file operation completed.",
        );

        let journal_op = match req.op {
            ManualFileOpKind::Create | ManualFileOpKind::Copy => Some(JournalOpKind::Create),
            ManualFileOpKind::Write | ManualFileOpKind::ManualRestore => {
                Some(JournalOpKind::Modify)
            }
            ManualFileOpKind::Rename => Some(JournalOpKind::Rename),
            ManualFileOpKind::Delete => Some(JournalOpKind::Delete),
            ManualFileOpKind::Read => None,
        };

        let journal_seq = if let Some(op_kind) = journal_op {
            match self.record_capture(CaptureEventInput {
                source_kind: CaptureSourceKind::WorkspaceFile,
                path: effective_path,
                revision_id: rev,
                content_digest: req.content_digest,
                operation: op_kind,
                tick: now_tick,
                causal_parent_seq: None,
                audit_seq: req.audit_seq,
                metadata_note: req.metadata_note,
                content_probe: None,
            }) {
                CaptureOutcome::Recorded { seq, .. } => Some(seq),
                CaptureOutcome::Excluded { .. } | CaptureOutcome::QuotaSkipped { .. } => None,
            }
        } else {
            None
        };

        Ok(ManualFileOpReceipt {
            allowed,
            journal_seq,
            audit_link_id,
        })
    }

    /// Attempts to record a minimal-metadata [`JournalEntry`] in Plane 1.
    ///
    /// Enforces all structural exclusions, secret markers, space scope rules, and `max_journal_bytes`.
    pub fn record_capture(&mut self, input: CaptureEventInput) -> CaptureOutcome {
        let norm_path = match evaluate_capture_eligibility(
            &self.policy,
            &self.revoked_scopes,
            input.source_kind,
            &input.path,
            &input.revision_id,
            &input.metadata_note,
            input.content_probe.as_deref(),
        ) {
            Ok(p) => p,
            Err(reason) => {
                return CaptureOutcome::Excluded {
                    reason,
                    opaque_message: reason.opaque_message(),
                };
            }
        };

        let Ok(revision_id) = validate_revision_id(&input.revision_id) else {
            return CaptureOutcome::Excluded {
                reason: ExclusionReason::InvalidPath,
                opaque_message: ExclusionReason::InvalidPath.opaque_message(),
            };
        };

        let note = sanitize_metadata_note(&input.metadata_note);
        let object_ref = compute_object_ref(&format!("{}:{norm_path}", self.policy.space_id));
        let estimated_bytes = estimate_journal_entry_bytes(
            &self.policy.space_id,
            &object_ref,
            &norm_path,
            &revision_id,
            &note,
        );

        if self.policy.max_journal_bytes == 0 || estimated_bytes > self.policy.max_journal_bytes {
            let gap_id = self.record_gap(None, GapReason::QuotaEvicted, input.tick);
            return CaptureOutcome::QuotaSkipped {
                gap_id,
                opaque_message: GapReason::QuotaEvicted.opaque_detail(),
            };
        }

        let seq = self.next_journal_seq;
        self.next_journal_seq = self.next_journal_seq.saturating_add(1);

        let entry = JournalEntry {
            seq,
            space_id: self.policy.space_id.clone(),
            object_ref,
            path: norm_path,
            revision_id,
            content_digest: input.content_digest,
            operation: input.operation,
            tick: input.tick,
            causal_parent_seq: input.causal_parent_seq,
            audit_seq: input.audit_seq,
            metadata_note: note,
            estimated_bytes,
        };
        self.journal.push_back(entry);

        let mut evicted_for_quota = 0usize;
        while self.retained_journal_bytes() > self.policy.max_journal_bytes {
            if let Some(evicted) = self.journal.pop_front() {
                evicted_for_quota += 1;
                self.scrub_cache_for_journal_seq(evicted.seq);
            } else {
                break;
            }
        }
        if evicted_for_quota > 0 {
            self.record_gap(None, GapReason::QuotaEvicted, input.tick);
        }

        CaptureOutcome::Recorded {
            seq,
            estimated_bytes,
            evicted_for_quota,
        }
    }

    /// Creates a new active [`RecoveryPlan`] in `Preview` state and pins its required revisions
    /// in Plane 2 with reference counting by `plan_id`.
    pub fn create_recovery_plan(
        &mut self,
        params: NewRecoveryPlanParams,
        now_tick: u64,
    ) -> Result<u64, PrivacyError> {
        if self.plans.contains_key(&params.plan_id) {
            return Err(PrivacyError::DuplicatePlanId);
        }
        if contains_sensitive_marker(&params.label, &self.policy.synthetic_secret_markers) {
            return Err(PrivacyError::SensitiveMarkerRejected);
        }

        let mut norm_scopes = Vec::with_capacity(params.source_scopes.len());
        for raw_scope in &params.source_scopes {
            let norm = self.validate_plan_scope(raw_scope)?;
            if !norm_scopes.iter().any(|s| s == &norm) {
                norm_scopes.push(norm);
            }
        }

        let mut validated_pins = Vec::with_capacity(params.required_revisions.len());
        let mut additional_active_bytes = 0usize;
        for req in &params.required_revisions {
            let rev_id = validate_revision_id(&req.revision_id)?;
            if contains_sensitive_marker(&rev_id, &self.policy.synthetic_secret_markers) {
                return Err(PrivacyError::SensitiveMarkerRejected);
            }
            let norm_path = self.validate_plan_scope(&req.scope_path)?;
            let eff_bytes = req
                .pinned_bytes
                .max(PINNED_REVISION_OVERHEAD_BYTES + rev_id.len() + norm_path.len());
            if !self.pinned_revisions.contains_key(&rev_id) {
                additional_active_bytes = additional_active_bytes.saturating_add(eff_bytes);
            }
            validated_pins.push((
                rev_id,
                norm_path,
                req.content_digest,
                eff_bytes,
                req.expires_at_tick,
            ));
        }

        // Enforce active-pin quota ceiling; abandoned pins are reclaimed during compaction.
        if self
            .active_pinned_bytes()
            .saturating_add(additional_active_bytes)
            > self.policy.max_pinned_bytes
        {
            return Err(PrivacyError::QuotaExceeded);
        }

        let mut required_revisions = Vec::with_capacity(validated_pins.len());
        for (rev_id, norm_path, digest, eff_bytes, exp_tick) in validated_pins {
            required_revisions.push(rev_id.clone());
            self.pinned_revisions
                .entry(rev_id.clone())
                .and_modify(|pin| {
                    pin.active_plan_ids.insert(params.plan_id);
                    if exp_tick > pin.expires_at_tick {
                        pin.expires_at_tick = exp_tick;
                    }
                })
                .or_insert_with(|| {
                    let mut refs = BTreeSet::new();
                    refs.insert(params.plan_id);
                    PinnedRevision {
                        revision_id: rev_id,
                        space_id: self.policy.space_id.clone(),
                        scope_path: norm_path,
                        content_digest: digest,
                        pinned_bytes: eff_bytes,
                        pinned_at_tick: now_tick,
                        expires_at_tick: exp_tick,
                        active_plan_ids: refs,
                    }
                });
        }

        let plan = RecoveryPlan {
            plan_id: params.plan_id,
            space_id: self.policy.space_id.clone(),
            label: sanitize_metadata_note(&params.label),
            state: RecoveryPlanState::Preview,
            source_scopes: norm_scopes,
            required_revisions,
            created_tick: now_tick,
            expires_at_tick: params.expires_at_tick,
            coverage_loss: None,
        };
        self.plans.insert(params.plan_id, plan);
        self.append_internal_audit_link(
            AuditObligationKind::PlanCreated,
            Some(params.plan_id),
            now_tick,
            "Recovery plan preview created with pinned revisions.",
        );
        Ok(params.plan_id)
    }

    /// Marks an active plan `Completed`, releasing its Plane 2 pin references (leaving unreferenced
    /// pins abandoned until compaction reclaims them) and appending an immutable audit link.
    pub fn complete_plan(&mut self, plan_id: u64, now_tick: u64) -> Result<(), PrivacyError> {
        let plan = self
            .plans
            .get_mut(&plan_id)
            .ok_or(PrivacyError::PlanNotFound)?;
        if !plan.state.holds_pins() {
            return Err(PrivacyError::PlanNotActive);
        }
        plan.state = RecoveryPlanState::Completed;
        self.release_plan_pin_refs(plan_id);
        self.scrub_cache_for_plan(plan_id);
        self.append_internal_audit_link(
            AuditObligationKind::PlanCompleted,
            Some(plan_id),
            now_tick,
            "Recovery plan completed; pin references released.",
        );
        Ok(())
    }

    /// Pins an additional revision in Plane 2 for an existing active recovery plan.
    pub fn pin_revision_for_plan(
        &mut self,
        plan_id: u64,
        req: PinRevisionRequest,
        now_tick: u64,
    ) -> Result<(), PrivacyError> {
        let holds = self
            .plans
            .get(&plan_id)
            .ok_or(PrivacyError::PlanNotFound)?
            .state
            .holds_pins();
        if !holds {
            return Err(PrivacyError::PlanNotActive);
        }

        let rev_id = validate_revision_id(&req.revision_id)?;
        if contains_sensitive_marker(&rev_id, &self.policy.synthetic_secret_markers) {
            return Err(PrivacyError::SensitiveMarkerRejected);
        }
        let norm_path = self.validate_plan_scope(&req.scope_path)?;
        let eff_bytes = req
            .pinned_bytes
            .max(PINNED_REVISION_OVERHEAD_BYTES + rev_id.len() + norm_path.len());

        let additional = if self.pinned_revisions.contains_key(&rev_id) {
            0
        } else {
            eff_bytes
        };
        if self.active_pinned_bytes().saturating_add(additional) > self.policy.max_pinned_bytes {
            return Err(PrivacyError::QuotaExceeded);
        }

        self.pinned_revisions
            .entry(rev_id.clone())
            .and_modify(|pin| {
                pin.active_plan_ids.insert(plan_id);
                if req.expires_at_tick > pin.expires_at_tick {
                    pin.expires_at_tick = req.expires_at_tick;
                }
            })
            .or_insert_with(|| {
                let mut refs = BTreeSet::new();
                refs.insert(plan_id);
                PinnedRevision {
                    revision_id: rev_id.clone(),
                    space_id: self.policy.space_id.clone(),
                    scope_path: norm_path,
                    content_digest: req.content_digest,
                    pinned_bytes: eff_bytes,
                    pinned_at_tick: now_tick,
                    expires_at_tick: req.expires_at_tick,
                    active_plan_ids: refs,
                }
            });

        if let Some(plan) = self.plans.get_mut(&plan_id)
            && !plan.required_revisions.iter().any(|r| r == &rev_id)
        {
            plan.required_revisions.push(rev_id);
        }
        Ok(())
    }

    /// Marks an active plan `Cancelled`, releasing its Plane 2 pin references and clearing caches.
    pub fn cancel_plan(&mut self, plan_id: u64, now_tick: u64) -> Result<(), PrivacyError> {
        let plan = self
            .plans
            .get_mut(&plan_id)
            .ok_or(PrivacyError::PlanNotFound)?;
        if !plan.state.holds_pins() {
            return Err(PrivacyError::PlanNotActive);
        }
        plan.state = RecoveryPlanState::Cancelled;
        self.release_plan_pin_refs(plan_id);
        self.scrub_cache_for_plan(plan_id);
        self.append_internal_audit_link(
            AuditObligationKind::PlanCancelled,
            Some(plan_id),
            now_tick,
            "Recovery plan cancelled; pin references released.",
        );
        Ok(())
    }

    /// Inserts an ephemeral derived cache record after checking exclusions and secret markers.
    pub fn put_derived_cache(&mut self, input: DerivedCacheInput) -> Result<(), PrivacyError> {
        let markers = &self.policy.synthetic_secret_markers;
        if input.cache_key.trim().is_empty()
            || contains_sensitive_marker(&input.cache_key, markers)
            || contains_sensitive_marker(&input.summary, markers)
        {
            return Err(PrivacyError::SensitiveMarkerRejected);
        }

        let mut norm_scopes = Vec::with_capacity(input.source_scopes.len());
        for raw in &input.source_scopes {
            let norm = self.validate_plan_scope(raw)?;
            norm_scopes.push(norm);
        }
        for rev in &input.revision_ids {
            if contains_sensitive_marker(rev, markers) {
                return Err(PrivacyError::SensitiveMarkerRejected);
            }
        }

        self.derived_cache.insert(
            input.cache_key.clone(),
            DerivedCacheEntry {
                cache_key: input.cache_key,
                plan_id: input.plan_id,
                source_scopes: norm_scopes,
                revision_ids: input.revision_ids,
                journal_seqs: input.journal_seqs,
                summary: sanitize_metadata_note(&input.summary),
                created_tick: input.created_tick,
            },
        );
        Ok(())
    }

    /// Appends an explicit Plane 3 [`AuditObligationLink`] referencing an external `audit_chain`
    /// sequence and SHA-256 hash. Never deleted by cleanup, compaction, or reboot recovery.
    pub fn record_audit_obligation(
        &mut self,
        audit_seq: u64,
        audit_entry_hash: &str,
        event_kind: AuditObligationKind,
        plan_id: Option<u64>,
        tick: u64,
    ) -> Result<u64, PrivacyError> {
        if audit_seq == 0 || !is_valid_sha256_hex(audit_entry_hash) {
            return Err(PrivacyError::InvalidAuditHash);
        }
        let link_id = self.next_audit_link_id;
        self.next_audit_link_id = self.next_audit_link_id.saturating_add(1);
        if audit_seq >= self.next_audit_chain_seq {
            self.next_audit_chain_seq = audit_seq.saturating_add(1);
        }
        self.audit_links.push(AuditObligationLink {
            link_id,
            audit_seq,
            audit_entry_hash: String::from(audit_entry_hash),
            space_id: self.policy.space_id.clone(),
            event_kind,
            plan_id,
            tick,
            opaque_summary: String::from("Immutable audit_chain obligation recorded."),
        });
        Ok(link_id)
    }

    pub fn retained_journal_bytes(&self) -> usize {
        self.journal
            .iter()
            .fold(0usize, |acc, e| acc.saturating_add(e.estimated_bytes))
    }

    pub fn retained_pinned_bytes(&self) -> usize {
        self.pinned_revisions
            .values()
            .fold(0usize, |acc, p| acc.saturating_add(p.pinned_bytes))
    }

    pub fn active_pinned_bytes(&self) -> usize {
        self.pinned_revisions
            .values()
            .filter(|p| !p.is_abandoned())
            .fold(0usize, |acc, p| acc.saturating_add(p.pinned_bytes))
    }

    pub fn journal_entry_count(&self) -> usize {
        self.journal.len()
    }

    pub fn pinned_revision_count(&self) -> usize {
        self.pinned_revisions.len()
    }

    pub fn abandoned_pin_count(&self) -> usize {
        self.pinned_revisions
            .values()
            .filter(|p| p.is_abandoned())
            .count()
    }

    pub fn derived_cache_len(&self) -> usize {
        self.derived_cache.len()
    }

    pub fn audit_obligation_links(&self) -> &[AuditObligationLink] {
        &self.audit_links
    }

    pub fn evidence_gaps(&self) -> &[EvidenceGap] {
        &self.evidence_gaps
    }

    pub fn recovery_plan(&self, plan_id: u64) -> Option<&RecoveryPlan> {
        self.plans.get(&plan_id)
    }

    pub fn compaction_phase(&self) -> CompactionPhase {
        self.compaction.phase
    }

    pub fn has_interrupted_compaction(&self) -> bool {
        self.compaction.interrupted
    }

    pub(crate) fn validate_plan_scope(&self, raw_scope: &str) -> Result<String, PrivacyError> {
        let norm = normalize_workspace_path(raw_scope).map_err(|_| PrivacyError::InvalidScope)?;
        if is_hard_excluded_path(&norm).is_some() {
            return Err(PrivacyError::HardExcludedScopeForbidden);
        }
        if contains_sensitive_marker(&norm, &self.policy.synthetic_secret_markers) {
            return Err(PrivacyError::SensitiveMarkerRejected);
        }
        if self
            .revoked_scopes
            .iter()
            .any(|rev| scopes_overlap(&norm, rev))
        {
            return Err(PrivacyError::ExcludedOrRevokedTarget);
        }
        if self
            .policy
            .excluded_scopes
            .iter()
            .any(|excl| path_within_scope(&norm, excl))
        {
            return Err(PrivacyError::ExcludedOrRevokedTarget);
        }
        if !self
            .policy
            .included_scopes
            .iter()
            .any(|incl| path_within_scope(&norm, incl))
        {
            return Err(PrivacyError::ExcludedOrRevokedTarget);
        }
        Ok(norm)
    }

    pub(crate) fn release_plan_pin_refs(&mut self, plan_id: u64) {
        for pin in self.pinned_revisions.values_mut() {
            pin.active_plan_ids.remove(&plan_id);
        }
    }

    pub(crate) fn scrub_cache_for_plan(&mut self, plan_id: u64) {
        self.derived_cache
            .retain(|_, entry| entry.plan_id != Some(plan_id));
    }

    pub(crate) fn scrub_cache_for_revision(&mut self, revision_id: &str) {
        self.derived_cache
            .retain(|_, entry| !entry.revision_ids.iter().any(|r| r == revision_id));
    }

    pub(crate) fn scrub_cache_for_journal_seq(&mut self, seq: u64) {
        self.derived_cache
            .retain(|_, entry| !entry.journal_seqs.contains(&seq));
    }

    pub(crate) fn record_gap(&mut self, plan_id: Option<u64>, reason: GapReason, tick: u64) -> u64 {
        let gap_id = self.next_gap_id;
        self.next_gap_id = self.next_gap_id.saturating_add(1);
        if self.evidence_gaps.len() >= MAX_EVIDENCE_GAPS {
            self.evidence_gaps.remove(0);
        }
        self.evidence_gaps.push(EvidenceGap {
            gap_id,
            plan_id,
            reason,
            recorded_tick: tick,
            opaque_detail: String::from(reason.opaque_detail()),
        });
        gap_id
    }

    pub(crate) fn append_internal_audit_link(
        &mut self,
        event_kind: AuditObligationKind,
        plan_id: Option<u64>,
        tick: u64,
        opaque_summary: &str,
    ) -> u64 {
        let link_id = self.next_audit_link_id;
        self.next_audit_link_id = self.next_audit_link_id.saturating_add(1);
        let audit_seq = self.next_audit_chain_seq;
        self.next_audit_chain_seq = self.next_audit_chain_seq.saturating_add(1);

        let payload = format!(
            "continuum-audit-v1|{}|{}|{}|{}|{}",
            self.policy.space_id,
            audit_seq,
            event_kind.as_str(),
            plan_id.unwrap_or(0),
            tick
        );
        let digest = sha256(payload.as_bytes());
        let audit_entry_hash = hex_encode_digest(&digest);

        self.audit_links.push(AuditObligationLink {
            link_id,
            audit_seq,
            audit_entry_hash,
            space_id: self.policy.space_id.clone(),
            event_kind,
            plan_id,
            tick,
            opaque_summary: String::from(opaque_summary),
        });
        link_id
    }
}

pub(crate) fn scopes_overlap(a: &str, b: &str) -> bool {
    path_within_scope(a, b) || path_within_scope(b, a)
}

fn validate_revision_id(raw: &str) -> Result<String, PrivacyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PrivacyError::InvalidRevisionId);
    }
    Ok(String::from(trimmed))
}

fn estimate_journal_entry_bytes(
    space_id: &str,
    object_ref: &str,
    path: &str,
    revision_id: &str,
    note: &str,
) -> usize {
    JOURNAL_ENTRY_OVERHEAD_BYTES
        .saturating_add(space_id.len())
        .saturating_add(object_ref.len())
        .saturating_add(path.len())
        .saturating_add(revision_id.len())
        .saturating_add(note.len())
}
