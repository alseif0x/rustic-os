// SPDX-License-Identifier: Apache-2.0
//! Disposable `RusticFs<D>` CoW [`TrialSession`] execution, branch reclamation,
//! and exact-digest atomic promotion (`#257`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, BranchId, BranchState, Error as FsError, MergeOutcome, RusticFs,
    TreeRef,
};

use super::fs_ops::{
    InventoryDiff, StartupProbeDiff, apply_plan_actions_in_branch, build_inventory_diff,
    build_startup_probe_diff, capture_inventory, is_system_level_path, map_fs_err,
    run_startup_probe, validate_action_paths, validate_scope,
};
use super::{
    ChangePlan, EvidenceDomain, PredictedMetric, RestartScope, TRIAL_SCHEMA_VERSION, TrialError,
    ValidatedVmEscalation, compute_change_plan_digest,
};

/// Complete read-only preview report produced by [`TrialSession::begin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialPreviewReport {
    pub schema_version: String,
    pub plan: ChangePlan,
    pub branch_id: BranchId,
    pub inventory_diff: InventoryDiff,
    pub startup_probe_diff: StartupProbeDiff,
    pub measured_branch_own_blocks: u64,
    pub measured_disk_delta_bytes: PredictedMetric<i64>,
    pub live_unchanged: bool,
    pub external_dispatches: u64,
    pub blocked_external_attempts: u64,
    pub vm_escalation_verified: bool,
    pub preview_digest: [u8; 32],
}

/// Exact-digest approval required to atomically promote a previewed [`TrialSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialPromotionApproval {
    pub approval_id: u64,
    pub plan_digest: [u8; 32],
    pub preview_digest: [u8; 32],
    pub hardware_confirmed: bool,
    pub expires_tick: u64,
}

/// Report returned by [`TrialSession::reclaim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialReclaimReport {
    pub branch_id: BranchId,
    pub reclaimed_blocks: u64,
    pub live_tree_digest: [u8; 32],
    pub live_unchanged: bool,
    pub fsck_clean: bool,
}

/// Report returned by [`TrialSession::promote`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialPromotionReport {
    pub branch_id: BranchId,
    pub merge_generation: u64,
    pub promoted_tree_digest: [u8; 32],
    pub preview_digest: [u8; 32],
    pub fsck_clean: bool,
}

/// Active Copy-on-Write trial session backed by a real disposable `RusticFs<D>` branch (`#257`).
#[derive(Clone, Debug)]
pub struct TrialSession {
    branch_id: BranchId,
    norm_scope: String,
    live_before_digest: [u8; 32],
    report: TrialPreviewReport,
    closed: bool,
}

impl TrialSession {
    /// Validates `plan`, enforces system-level VM escalation and `/vault` exclusions, creates a
    /// disposable `RusticFs<D>` CoW branch, executes all actions strictly inside the branch,
    /// compares before/after inventories and startup probes, and guarantees `live_unchanged`
    /// and `external_dispatches == 0`.
    pub fn begin<D: BlockDevice>(
        fs: &mut RusticFs<D>,
        plan: ChangePlan,
        vm_escalation: Option<&ValidatedVmEscalation>,
        startup_targets: &[String],
        now_tick: u64,
    ) -> Result<Self, TrialError> {
        if plan.schema_version != TRIAL_SCHEMA_VERSION {
            return Err(TrialError::InvalidPlan(
                "unsupported trial plan schema version".to_string(),
            ));
        }
        if compute_change_plan_digest(&plan) != plan.plan_digest {
            return Err(TrialError::PlanDigestMismatch);
        }

        let norm_scope = validate_scope(&plan.scope)?;
        let mut needs_vm = plan.requires_system_escalation
            || plan.restart_requirement.scope == RestartScope::SystemReboot
            || is_system_level_path(&norm_scope);

        for action in &plan.actions {
            validate_action_paths(action, &norm_scope, &mut needs_vm)?;
        }

        let vm_escalation_verified = if needs_vm {
            match vm_escalation {
                Some(esc)
                    if esc.validated
                        && esc.vm_receipt_id > 0
                        && esc.evidence_domain == EvidenceDomain::DisposableVm
                        && esc.plan_digest == plan.plan_digest =>
                {
                    true
                }
                _ => return Err(TrialError::SystemEscalationRequiresValidatedVm),
            }
        } else {
            false
        };

        let live_before = capture_inventory(fs, TreeRef::Live, &norm_scope)?;
        let before_probe =
            run_startup_probe(fs, TreeRef::Live, startup_targets, plan.evidence_domain)?;

        let branch_info = fs
            .branch_create(&norm_scope, now_tick)
            .map_err(map_fs_err)?;
        let branch_id = branch_info.id;
        let branch_tree = TreeRef::Branch(branch_id);

        if let Err(err) =
            apply_plan_actions_in_branch(fs, branch_tree, &norm_scope, &plan.actions, now_tick)
        {
            let _ = fs.branch_drop(branch_id);
            return Err(err);
        }

        let after_inventory = match capture_inventory(fs, branch_tree, &norm_scope) {
            Ok(inv) => inv,
            Err(err) => {
                let _ = fs.branch_drop(branch_id);
                return Err(err);
            }
        };
        let after_probe =
            match run_startup_probe(fs, branch_tree, startup_targets, plan.evidence_domain) {
                Ok(probe) => probe,
                Err(err) => {
                    let _ = fs.branch_drop(branch_id);
                    return Err(err);
                }
            };
        let usage = match fs.branch_usage(branch_id) {
            Ok(u) => u,
            Err(err) => {
                let _ = fs.branch_drop(branch_id);
                return Err(map_fs_err(err));
            }
        };

        let live_after = capture_inventory(fs, TreeRef::Live, &norm_scope)?;
        let live_unchanged = live_after.tree_digest == live_before.tree_digest
            && live_after.files == live_before.files;

        let inventory_diff = build_inventory_diff(&live_before, &after_inventory);
        let startup_probe_diff = build_startup_probe_diff(before_probe, after_probe);

        let before_bytes: i64 = live_before
            .files
            .values()
            .fold(0i64, |acc, f| acc.saturating_add(f.size as i64));
        let after_bytes: i64 = after_inventory
            .files
            .values()
            .fold(0i64, |acc, f| acc.saturating_add(f.size as i64));
        let measured_delta = after_bytes.saturating_sub(before_bytes);
        let measured_disk_delta_bytes = PredictedMetric::measured(
            measured_delta,
            plan.evidence_domain,
            format!(
                "measured directly on CoW branch {} (own_blocks={}, block_bytes={})",
                branch_id,
                usage.own_blocks,
                usage.own_blocks.saturating_mul(BLOCK_SIZE as u64)
            ),
        );

        let preview_digest = compute_preview_digest(
            &plan.plan_digest,
            branch_id,
            &live_before.tree_digest,
            &after_inventory.tree_digest,
            &inventory_diff.diff_digest,
        );

        let report = TrialPreviewReport {
            schema_version: TRIAL_SCHEMA_VERSION.to_string(),
            plan,
            branch_id,
            inventory_diff,
            startup_probe_diff,
            measured_branch_own_blocks: usage.own_blocks,
            measured_disk_delta_bytes,
            live_unchanged,
            external_dispatches: 0,
            blocked_external_attempts: 0,
            vm_escalation_verified,
            preview_digest,
        };

        Ok(Self {
            branch_id,
            norm_scope,
            live_before_digest: live_before.tree_digest,
            report,
            closed: false,
        })
    }

    pub fn report(&self) -> &TrialPreviewReport {
        &self.report
    }

    pub const fn branch_id(&self) -> BranchId {
        self.branch_id
    }

    /// Always stays `0`: disposable previews NEVER execute external side effects.
    pub const fn external_dispatches(&self) -> u64 {
        self.report.external_dispatches
    }

    /// Fail-closed guard rejecting any outbound/external side effect attempted during preview.
    pub fn attempt_external_dispatch(&mut self, _destination: &str) -> Result<(), TrialError> {
        self.report.blocked_external_attempts =
            self.report.blocked_external_attempts.saturating_add(1);
        Err(TrialError::ExternalSideEffectForbidden)
    }

    /// Discards the disposable CoW branch, reclaims its blocks, runs `fsck`, and verifies
    /// live tree integrity remains byte-identical to pre-trial state.
    pub fn reclaim<D: BlockDevice>(
        mut self,
        fs: &mut RusticFs<D>,
    ) -> Result<TrialReclaimReport, TrialError> {
        if self.closed {
            return Err(TrialError::BranchAlreadyClosed(self.branch_id));
        }
        let reclaimed_blocks = match fs.branch_usage(self.branch_id) {
            Ok(usage) => {
                fs.branch_drop(self.branch_id).map_err(map_fs_err)?;
                usage.reclaimable_blocks
            }
            Err(FsError::NotFound) => 0,
            Err(err) => return Err(map_fs_err(err)),
        };
        self.closed = true;
        fs.fsck().map_err(map_fs_err)?;
        let live_now = capture_inventory(fs, TreeRef::Live, &self.norm_scope)?;
        Ok(TrialReclaimReport {
            branch_id: self.branch_id,
            reclaimed_blocks,
            live_tree_digest: live_now.tree_digest,
            live_unchanged: live_now.tree_digest == self.live_before_digest,
            fsck_clean: true,
        })
    }

    /// Atomically promotes the exact reviewed CoW branch into `TreeRef::Live` after verifying
    /// exact plan/preview digests, hardware confirmation, and TTL.
    pub fn promote<D: BlockDevice>(
        mut self,
        fs: &mut RusticFs<D>,
        approval: &TrialPromotionApproval,
        now_tick: u64,
    ) -> Result<TrialPromotionReport, TrialError> {
        if self.closed {
            return Err(TrialError::BranchAlreadyClosed(self.branch_id));
        }
        if !approval.hardware_confirmed {
            return Err(TrialError::HardwareConfirmationRequired);
        }
        if now_tick >= approval.expires_tick {
            return Err(TrialError::ApprovalExpired);
        }
        if approval.plan_digest != self.report.plan.plan_digest {
            return Err(TrialError::PlanDigestMismatch);
        }
        if approval.preview_digest != self.report.preview_digest {
            return Err(TrialError::PreviewDigestMismatch);
        }

        let info = fs.branch_info(self.branch_id).map_err(map_fs_err)?;
        let sealed_gen = match info.state {
            BranchState::Open => fs.branch_seal(self.branch_id).map_err(map_fs_err)?,
            BranchState::Sealed => info.generation,
            BranchState::Merged => return Err(TrialError::BranchAlreadyClosed(self.branch_id)),
        };

        let merge_generation = match fs
            .branch_merge(self.branch_id, sealed_gen, now_tick)
            .map_err(map_fs_err)?
        {
            MergeOutcome::Applied { generation, .. } => generation,
            MergeOutcome::Conflicts(conflicts) => {
                return Err(TrialError::MergeConflicts(conflicts));
            }
            MergeOutcome::HeadMoved { generation } => {
                return Err(TrialError::BranchHeadMoved { generation });
            }
        };

        self.closed = true;
        fs.fsck().map_err(map_fs_err)?;
        let live_now = capture_inventory(fs, TreeRef::Live, &self.norm_scope)?;

        Ok(TrialPromotionReport {
            branch_id: self.branch_id,
            merge_generation,
            promoted_tree_digest: live_now.tree_digest,
            preview_digest: self.report.preview_digest,
            fsck_clean: true,
        })
    }
}

fn compute_preview_digest(
    plan_digest: &[u8; 32],
    branch_id: BranchId,
    live_tree_digest: &[u8; 32],
    candidate_tree_digest: &[u8; 32],
    diff_digest: &[u8; 32],
) -> [u8; 32] {
    let mut payload = Vec::new();
    payload.extend_from_slice(TRIAL_SCHEMA_VERSION.as_bytes());
    payload.extend_from_slice(b"\0preview\0");
    payload.extend_from_slice(plan_digest);
    payload.extend_from_slice(&branch_id.to_le_bytes());
    payload.extend_from_slice(live_tree_digest);
    payload.extend_from_slice(candidate_tree_digest);
    payload.extend_from_slice(diff_digest);
    sha256(&payload)
}
