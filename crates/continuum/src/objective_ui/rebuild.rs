// SPDX-License-Identifier: Apache-2.0
//! Interactive "Rebuild without this change" controller separating read-only `Preview` (`0` live
//! writes), `Discard`, and hardware-confirmed exact-digest `Apply` with workspace drift detection (`#358`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::{CallerAuthView, hex_encode_digest};
use rustic_crypto::sha256;
use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, BranchId, MemoryBlockDevice, RusticFs, TreeRef};

use crate::fixture5::{
    DEFAULT_WORKSPACE_SCOPE, FIXTURE5_SPACE_ID, Fixture5Trace, README_REL_PATH, SmokeTestReport,
    build_fixture5_on_rusticfs_with_blocks, compute_tree_digest, read_workspace_tree,
    run_smoke_test_fs, workspace_path, write_fs_file,
};
use crate::impact::{
    ImpactClass, ImpactGraph, ObjectRevKey, RecoveryClass, RecoveryPlan, TraversalLimits,
    detect_base_drift_on_fs,
};
use crate::promotion::{
    PromotionApproval, PromotionAuthority, PromotionJournal, PromotionOutcome, PromotionRequest,
    compute_reviewed_diff_digest, promote_candidate,
};
use crate::replay::{
    ExternalEffectCounter, ReplayAdapterRegistry, ReplayControl, ReplaySandboxPolicy,
    WhatIfPreviewResult, execute_whatif_replay, reclaim_preview_branch,
};
use crate::task_resume::{
    AppResumeCapabilities, DocumentResumeState, InertTerminalLine, ProjectSwitcher,
    RestoreEnvironment, StagedRestorePlan, TASK_RESUME_SCHEMA_VERSION, TaskResumeCheckpoint,
    TaskResumeError, WindowPlacement, WindowRect,
};

use super::{
    EvidenceLabel, ObjectiveAttemptRef, ObjectiveStatus, ObjectiveSummary, ObjectiveUiError,
    ObjectiveWorkspace, ProcessSummary, VerifiedOutcomeBadge,
};

/// Lifecycle phase of the interactive "Rebuild without this change" controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum RebuildPhase {
    #[default]
    Idle,
    PreviewReady,
    StaleNeedsFreshReview,
    Discarded,
    Applied,
}

impl RebuildPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::PreviewReady => "preview_ready",
            Self::StaleNeedsFreshReview => "stale_needs_fresh_review",
            Self::Discarded => "discarded",
            Self::Applied => "applied",
        }
    }
}

/// Plain-language explanation for one item classified during "Rebuild without this change".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffectedItemExplanation {
    pub item_id: String,
    pub category: String,
    pub paths: Vec<String>,
    pub evidence_label: EvidenceLabel,
    pub explanation: String,
}

/// Live vs. candidate verification summary shown side by side in the preview UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestComparisonSummary {
    pub passed: bool,
    pub dep_version: Option<String>,
    pub bundle_dep_version: Option<String>,
    pub failures: Vec<String>,
}

impl From<&SmokeTestReport> for TestComparisonSummary {
    fn from(rep: &SmokeTestReport) -> Self {
        Self {
            passed: rep.passed,
            dep_version: rep.dep_version.clone(),
            bundle_dep_version: rep.bundle_dep_version.clone(),
            failures: rep.failures.clone(),
        }
    }
}

/// Branch storage and cleanup cost estimate surfaced during Preview (`#358`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupCostEstimate {
    pub branch_id: BranchId,
    pub own_blocks: u64,
    pub reclaimable_bytes: u64,
    pub estimated_cleanup_ops: usize,
}

/// Complete read-only Preview model rendered by both GUI and CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebuildPreviewModel {
    pub plan_id: u64,
    pub plan_digest: [u8; 32],
    pub reviewed_diff_digest: [u8; 32],
    pub candidate_tree_digest: [u8; 32],
    pub live_tree_digest_at_preview: [u8; 32],
    pub approval_digest: [u8; 32],
    pub branch_id: BranchId,
    pub scope: String,
    pub selected_operation: String,
    pub preserved_work: Vec<AffectedItemExplanation>,
    pub regenerated_outputs: Vec<AffectedItemExplanation>,
    pub conflicts: Vec<AffectedItemExplanation>,
    pub irreversible_effects: Vec<AffectedItemExplanation>,
    pub live_test_result: TestComparisonSummary,
    pub candidate_test_result: TestComparisonSummary,
    pub cleanup_cost: CleanupCostEstimate,
    pub live_writes_during_preview: u64,
    pub auto_promotable: bool,
    pub stale: bool,
    pub stale_reason: Option<String>,
    pub phase: RebuildPhase,
}

/// Computes the exact-content SHA-256 approval digest binding a previewed recovery plan,
/// reviewed diff, live baseline tree, and candidate tree.
pub fn compute_approval_digest(
    plan_digest: &[u8; 32],
    reviewed_diff_digest: &[u8; 32],
    live_tree_digest: &[u8; 32],
    candidate_tree_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(buf, "schema=continuum-rebuild-approval-v1");
    let _ = writeln!(buf, "plan={}", hex_encode_digest(plan_digest));
    let _ = writeln!(buf, "diff={}", hex_encode_digest(reviewed_diff_digest));
    let _ = writeln!(buf, "live={}", hex_encode_digest(live_tree_digest));
    let _ = writeln!(
        buf,
        "candidate={}",
        hex_encode_digest(candidate_tree_digest)
    );
    sha256(buf.as_bytes())
}

/// Interactive "Rebuild without this change" controller (`Preview` / `Discard` / `Apply`).
#[derive(Clone, Debug, Default)]
pub struct RebuildController {
    active_plan: Option<RecoveryPlan>,
    active_preview: Option<RebuildPreviewModel>,
    live_snapshot_at_preview: BTreeMap<String, [u8; 32]>,
    last_whatif: Option<WhatIfPreviewResult>,
}

impl RebuildController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_plan(&self) -> Option<&RecoveryPlan> {
        self.active_plan.as_ref()
    }

    pub fn active_preview(&self) -> Option<&RebuildPreviewModel> {
        self.active_preview.as_ref()
    }

    pub fn last_whatif(&self) -> Option<&WhatIfPreviewResult> {
        self.last_whatif.as_ref()
    }

    /// Runs read-only `Preview` (`0` live writes) on a disposable `RusticFS` CoW branch,
    /// returning the structured [`RebuildPreviewModel`].
    #[allow(clippy::too_many_arguments)]
    pub fn preview<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        graph: &ImpactGraph,
        plan_id: u64,
        target_op_id: &str,
        caller: &CallerAuthView,
        scope: &str,
        preimages: &BTreeMap<ObjectRevKey, Vec<u8>>,
        registry: &ReplayAdapterRegistry,
        control: ReplayControl,
        external_counter: &mut ExternalEffectCounter,
    ) -> Result<&RebuildPreviewModel, ObjectiveUiError> {
        let live_before_map = read_workspace_tree(fs, TreeRef::Live, scope)?;
        let live_before_digest = compute_tree_digest(&live_before_map);
        let live_snapshot: BTreeMap<String, [u8; 32]> = live_before_map
            .iter()
            .map(|(k, v)| (k.clone(), sha256(v)))
            .collect();

        let limits = TraversalLimits::new(scope);
        let plan = graph.plan_recovery(plan_id, &[target_op_id], caller, &limits)?;

        let whatif = execute_whatif_replay(
            fs,
            &plan,
            preimages,
            registry,
            ReplaySandboxPolicy::strict_zero_egress(),
            control,
            external_counter,
        )?;

        let live_after_map = read_workspace_tree(fs, TreeRef::Live, scope)?;
        let live_after_digest = compute_tree_digest(&live_after_map);
        let live_writes_during_preview =
            if live_after_digest == live_before_digest && live_after_map == live_before_map {
                0
            } else {
                1
            };

        let reviewed_diff_digest = compute_reviewed_diff_digest(fs, whatif.branch_id)?;
        let approval_digest = compute_approval_digest(
            &plan.plan_digest,
            &reviewed_diff_digest,
            &live_before_digest,
            &whatif.manifest.candidate_tree_digest,
        );

        let usage = fs.branch_usage(whatif.branch_id)?;
        let cleanup_cost = CleanupCostEstimate {
            branch_id: whatif.branch_id,
            own_blocks: usage.own_blocks,
            reclaimable_bytes: usage.reclaimable_blocks.saturating_mul(BLOCK_SIZE as u64),
            estimated_cleanup_ops: whatif.branch_change_count.max(1),
        };

        let mut preserved_work = Vec::new();
        let mut regenerated_outputs = Vec::new();
        let mut conflicts = Vec::new();
        let mut irreversible_effects = Vec::new();

        for entry in &plan.entries {
            let ev_label = if entry.opaque_restricted {
                EvidenceLabel::Unavailable
            } else if entry.recovery_class == RecoveryClass::Unknown {
                EvidenceLabel::Unknown
            } else if entry.recovery_class == RecoveryClass::HumanReview {
                EvidenceLabel::Inferred
            } else {
                EvidenceLabel::Observed
            };
            let item = AffectedItemExplanation {
                item_id: entry.op_id.clone(),
                category: entry.classification.as_str().to_string(),
                paths: entry.affected_paths.clone(),
                evidence_label: ev_label,
                explanation: entry.reason.clone(),
            };
            match entry.classification {
                ImpactClass::Preserve => preserved_work.push(item),
                ImpactClass::Recompute | ImpactClass::Remove => regenerated_outputs.push(item),
                ImpactClass::ResolveConflict | ImpactClass::Review => conflicts.push(item),
                ImpactClass::Blocked => {
                    if entry.recovery_class == RecoveryClass::Irreversible {
                        irreversible_effects.push(item);
                    } else {
                        conflicts.push(item);
                    }
                }
            }
        }
        for comp in &whatif.compensation_proposals {
            irreversible_effects.push(AffectedItemExplanation {
                item_id: comp.source_op_id.clone(),
                category: "separate_compensation".into(),
                paths: Vec::new(),
                evidence_label: EvidenceLabel::Observed,
                explanation: comp.proposed_action.clone(),
            });
        }

        let preview = RebuildPreviewModel {
            plan_id: plan.plan_id,
            plan_digest: plan.plan_digest,
            reviewed_diff_digest,
            candidate_tree_digest: whatif.manifest.candidate_tree_digest,
            live_tree_digest_at_preview: live_before_digest,
            approval_digest,
            branch_id: whatif.branch_id,
            scope: plan.scope.clone(),
            selected_operation: target_op_id.to_string(),
            preserved_work,
            regenerated_outputs,
            conflicts,
            irreversible_effects,
            live_test_result: TestComparisonSummary::from(&whatif.live_smoke),
            candidate_test_result: TestComparisonSummary::from(&whatif.candidate_smoke),
            cleanup_cost,
            live_writes_during_preview,
            auto_promotable: whatif.auto_promotable,
            stale: false,
            stale_reason: None,
            phase: RebuildPhase::PreviewReady,
        };

        self.active_plan = Some(plan);
        self.live_snapshot_at_preview = live_snapshot;
        self.active_preview = Some(preview);
        self.last_whatif = Some(whatif);

        Ok(self.active_preview.as_ref().expect("preview set"))
    }

    /// Inspects live `RusticFS` files while the comparison is open; if ANY live file changed,
    /// marks the preview stale and explains why fresh review & approval are required.
    pub fn check_workspace_drift<D: BlockDevice>(
        &mut self,
        fs: &RusticFs<D>,
    ) -> Result<bool, ObjectiveUiError> {
        let Some(plan) = self.active_plan.as_ref() else {
            return Err(ObjectiveUiError::NoActivePreview);
        };
        let Some(preview) = self.active_preview.as_mut() else {
            return Err(ObjectiveUiError::NoActivePreview);
        };

        let mut drifted_paths = Vec::new();
        let base_drift = detect_base_drift_on_fs(plan, fs)?;
        for entry in base_drift.entries {
            if !drifted_paths.contains(&entry.path) {
                drifted_paths.push(entry.path);
            }
        }

        let live_now = read_workspace_tree(fs, TreeRef::Live, &preview.scope)?;
        let live_now_digests: BTreeMap<String, [u8; 32]> = live_now
            .iter()
            .map(|(k, v)| (k.clone(), sha256(v)))
            .collect();
        for (rel, old_dig) in &self.live_snapshot_at_preview {
            match live_now_digests.get(rel) {
                None => {
                    let p = format!("{}/{}", preview.scope.trim_end_matches('/'), rel);
                    if !drifted_paths.contains(&p) {
                        drifted_paths.push(p);
                    }
                }
                Some(new_dig) if new_dig != old_dig => {
                    let p = format!("{}/{}", preview.scope.trim_end_matches('/'), rel);
                    if !drifted_paths.contains(&p) {
                        drifted_paths.push(p);
                    }
                }
                Some(_) => {}
            }
        }
        for rel in live_now_digests.keys() {
            if !self.live_snapshot_at_preview.contains_key(rel) {
                let p = format!("{}/{}", preview.scope.trim_end_matches('/'), rel);
                if !drifted_paths.contains(&p) {
                    drifted_paths.push(p);
                }
            }
        }

        if !drifted_paths.is_empty() {
            let reason = format!(
                "Live workspace changed while comparison was open ({}); comparison results are stale and fresh review + exact-content approval are required before Apply.",
                drifted_paths.join(", ")
            );
            preview.stale = true;
            preview.stale_reason = Some(reason);
            preview.phase = RebuildPhase::StaleNeedsFreshReview;
            return Ok(true);
        }
        Ok(false)
    }

    /// Discards the active preview, reclaiming its disposable CoW branch cleanly with `0` live writes.
    pub fn discard<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
    ) -> Result<BranchId, ObjectiveUiError> {
        let Some(preview) = self.active_preview.as_mut() else {
            return Err(ObjectiveUiError::NoActivePreview);
        };
        let branch_id = preview.branch_id;
        if preview.phase != RebuildPhase::Discarded && preview.phase != RebuildPhase::Applied {
            reclaim_preview_branch(fs, branch_id)?;
            preview.phase = RebuildPhase::Discarded;
        }
        Ok(branch_id)
    }

    /// Applies the reviewed candidate branch atomically via `#356` scoped 3-way merge.
    ///
    /// Strictly enforces:
    /// - Fresh workspace drift check (refuses stale comparisons with plain-language explanation)
    /// - Hardware-confirmed valid `ADR-0002` authority
    /// - Exact-content `provided_approval_digest == preview.approval_digest`
    #[allow(clippy::too_many_arguments)]
    pub fn apply<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        journal: &mut PromotionJournal,
        authority: &PromotionAuthority,
        provided_approval_digest: [u8; 32],
        approval_id: u64,
        caused_by_op_id: u64,
        idempotency_key: &str,
        now_tick: u64,
        expires_tick: u64,
    ) -> Result<PromotionOutcome, ObjectiveUiError> {
        if !authority.hardware_confirmed {
            return Err(ObjectiveUiError::HardwareConfirmationRequired);
        }
        if !authority.authority_valid {
            return Err(ObjectiveUiError::Unauthorized);
        }
        if self.check_workspace_drift(fs)? {
            let reason = self
                .active_preview
                .as_ref()
                .and_then(|p| p.stale_reason.clone())
                .unwrap_or_else(|| "Comparison is stale; fresh review required.".into());
            return Err(ObjectiveUiError::ComparisonStaleNeedsFreshReview(reason));
        }
        let Some(plan) = self.active_plan.as_ref() else {
            return Err(ObjectiveUiError::NoActivePreview);
        };
        let Some(preview) = self.active_preview.as_ref() else {
            return Err(ObjectiveUiError::NoActivePreview);
        };
        if !preview.auto_promotable {
            return Err(ObjectiveUiError::PreviewNotAutoPromotable(
                "Preview has unresolved conflicts, blocked operations, or failed candidate checks."
                    .into(),
            ));
        }
        if provided_approval_digest != preview.approval_digest {
            return Err(ObjectiveUiError::ApprovalDigestMismatch);
        }

        let required_inputs: Vec<String> = plan.pinned_base_revisions.keys().cloned().collect();
        let req_refs: Vec<&str> = required_inputs.iter().map(String::as_str).collect();
        let approval = PromotionApproval::capture_from_branch(
            fs,
            approval_id,
            plan.plan_id,
            plan.plan_digest,
            preview.branch_id,
            &req_refs,
            approval_id.max(1),
            expires_tick,
            plan.complete,
        )?;
        let req = PromotionRequest {
            idempotency_key: idempotency_key.to_string(),
            branch_id: preview.branch_id,
            caused_by_op_id,
            approval,
            non_revertible_effects: Vec::new(),
        };
        let outcome = promote_candidate(fs, journal, &req, authority, now_tick)?;
        if matches!(outcome, PromotionOutcome::Committed { .. })
            && let Some(p) = self.active_preview.as_mut()
        {
            p.phase = RebuildPhase::Applied;
        }
        Ok(outcome)
    }
}

/// Self-contained live `RusticFS` session combining the `#351` fixture volume, [`ImpactGraph`],
/// [`RebuildController`], and [`PromotionJournal`] for Ring-3 `context-srv` RPC hosting.
pub struct LiveFixtureSession {
    fs: RusticFs<MemoryBlockDevice>,
    pub trace: Fixture5Trace,
    pub graph: ImpactGraph,
    pub controller: RebuildController,
    pub journal: PromotionJournal,
    pub external_counter: ExternalEffectCounter,
}

impl LiveFixtureSession {
    /// Boots a compact 1 MiB (256-block) in-memory `RusticFS` volume executing `#351` end-to-end.
    pub fn new(seed: u64) -> Result<Self, ObjectiveUiError> {
        let (fs, trace) = build_fixture5_on_rusticfs_with_blocks(seed, 256)?;
        let graph = trace.build_impact_graph()?;
        Ok(Self {
            fs,
            trace,
            graph,
            controller: RebuildController::new(),
            journal: PromotionJournal::new(),
            external_counter: ExternalEffectCounter::new(),
        })
    }

    pub fn preview_target(
        &mut self,
        plan_id: u64,
        target_op_id: &str,
        caller: &CallerAuthView,
        scope: &str,
        start_tick: u64,
    ) -> Result<&RebuildPreviewModel, ObjectiveUiError> {
        let registry = ReplayAdapterRegistry::with_builtin_adapters();
        let control = ReplayControl {
            start_tick,
            ..ReplayControl::default()
        };
        self.controller.preview(
            &mut self.fs,
            &self.graph,
            plan_id,
            target_op_id,
            caller,
            scope,
            &self.trace.preimages,
            &registry,
            control,
            &mut self.external_counter,
        )
    }

    pub fn check_drift(&mut self) -> Result<bool, ObjectiveUiError> {
        self.controller.check_workspace_drift(&self.fs)
    }

    pub fn discard(&mut self) -> Result<BranchId, ObjectiveUiError> {
        self.controller.discard(&mut self.fs)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        &mut self,
        authority: &PromotionAuthority,
        provided_approval_digest: [u8; 32],
        approval_id: u64,
        caused_by_op_id: u64,
        idempotency_key: &str,
        now_tick: u64,
        expires_tick: u64,
    ) -> Result<PromotionOutcome, ObjectiveUiError> {
        self.controller.apply(
            &mut self.fs,
            &mut self.journal,
            authority,
            provided_approval_digest,
            approval_id,
            caused_by_op_id,
            idempotency_key,
            now_tick,
            expires_tick,
        )
    }

    pub fn live_smoke_passed(&self) -> Result<bool, ObjectiveUiError> {
        Ok(run_smoke_test_fs(&self.fs, TreeRef::Live, DEFAULT_WORKSPACE_SCOPE)?.passed)
    }

    pub fn plan_task_restore(
        &self,
        switcher: &ProjectSwitcher,
        project_id: &str,
        caller: &CallerAuthView,
        env: &RestoreEnvironment,
    ) -> Result<StagedRestorePlan, TaskResumeError> {
        switcher.plan_staged_restore(project_id, caller, &self.fs, env)
    }

    /// Writes a live file inside the session's workspace (used for testing live drift detection).
    pub fn write_live_file(
        &mut self,
        rel_path: &str,
        bytes: &[u8],
        tick: u64,
    ) -> Result<(), ObjectiveUiError> {
        let abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, rel_path);
        write_fs_file(&mut self.fs, TreeRef::Live, &abs, bytes, tick)?;
        Ok(())
    }

    /// Seeds default `#351` objective, process, timeline, and opt-in task resume checkpoint.
    pub fn seed_default_ui(
        &self,
        workspace: &mut ObjectiveWorkspace,
        switcher: &mut ProjectSwitcher,
    ) {
        workspace.register_process(ProcessSummary {
            pid: 42,
            name: "context-srv".into(),
            state: "running".into(),
            space_id: FIXTURE5_SPACE_ID.into(),
            scope: DEFAULT_WORKSPACE_SCOPE.into(),
        });
        let _ = workspace.register_objective(ObjectiveSummary {
            objective_id: "intent_001".into(),
            space_id: FIXTURE5_SPACE_ID.into(),
            project_id: "proj_fixture5".into(),
            title: "Keep compatible dependency A and fresh docs bundle".into(),
            owner: "operator".into(),
            status: ObjectiveStatus::Running,
            blockers: alloc::vec!["dist/bundle.txt built from incompatible dep B".into()],
            attempts: alloc::vec![ObjectiveAttemptRef {
                attempt_id: "att_001".into(),
                worker: "agent_worker_1".into(),
                status: "completed".into(),
                started_tick: 10,
                grant_id: 7001,
            }],
            workers: alloc::vec!["agent_worker_1".into(), "agent_worker_2".into()],
            authorized_scopes: alloc::vec![DEFAULT_WORKSPACE_SCOPE.into()],
            shared_resources: Vec::new(),
            verified_outcomes: alloc::vec![VerifiedOutcomeBadge {
                receipt_id: 1,
                label: "Live smoke test failed on dep B".into(),
                passed: false,
                evidence_label: EvidenceLabel::Observed,
            }],
            active_worker_leases: 1,
            redacted: false,
        });
        workspace.ingest_operations("proj_fixture5", &self.trace.operations);

        let _ = switcher.register_project(
            "proj_fixture5",
            "ws_fixture5",
            FIXTURE5_SPACE_ID,
            "Continuum 5-Doc Workspace",
            DEFAULT_WORKSPACE_SCOPE,
        );
        let readme_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, README_REL_PATH);
        let docs = self
            .trace
            .live_revisions
            .get(&readme_abs)
            .cloned()
            .map(|pin| {
                alloc::vec![DocumentResumeState {
                    doc_id: "fixture5_readme".into(),
                    canonical_path: pin.path,
                    inode_hint: pin.object_id,
                    revision: pin.revision,
                    content_sha256: pin.digest,
                    cursor_line: 4,
                    cursor_col: 2,
                    selection_start: None,
                    selection_end: None,
                    scroll_top: 1,
                    scroll_left: 0,
                    draft_handle: None,
                }]
            })
            .unwrap_or_default();
        let _ = switcher.record_checkpoint(TaskResumeCheckpoint {
            schema_version: TASK_RESUME_SCHEMA_VERSION.into(),
            checkpoint_id: 0,
            project_id: "proj_fixture5".into(),
            workspace_id: "ws_fixture5".into(),
            space_id: FIXTURE5_SPACE_ID.into(),
            workspace_scope: DEFAULT_WORKSPACE_SCOPE.into(),
            app_id: "rustic-editor".into(),
            compatible_app_version: "1.0.0".into(),
            capabilities: AppResumeCapabilities::full_editor("rustic-editor", "1.0.0"),
            documents: docs,
            windows: alloc::vec![WindowPlacement {
                window_id: "win_fixture5_editor".into(),
                title: "README.md - Continuum".into(),
                rect: WindowRect::new(48, 48, 800, 520),
                monitor_id: "eDP-1".into(),
                focused: true,
                keyboard_focus_index: 0,
            }],
            terminal_history: alloc::vec![InertTerminalLine::new(
                "continuum preview op_001",
                DEFAULT_WORKSPACE_SCOPE,
                0,
                20,
            )],
            saved_tick: 25,
            last_activity: "Inspecting README.md after reboot".into(),
            changes_since_leaving: alloc::vec!["dist/bundle.txt stale under dep B".into()],
            stale_evidence_flags: alloc::vec!["smoke_test_dep_b_failed".into()],
            blockers: alloc::vec!["Remove op_001 to restore dep A".into()],
            opt_in_confirmed: true,
        });
    }
}
