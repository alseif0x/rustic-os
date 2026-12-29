// SPDX-License-Identifier: Apache-2.0
//! Isolated CoW trial verification, misleading-fix rejection, policy + `ADR-0007` hardware
//! approval gating, rollback checkpointing, retry bounding, and interrupted repair recovery
//! (`#258`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::continuum_privacy::is_hard_excluded_path;
use rustic_agent::hex_encode_digest;
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

use crate::trial::{
    AffectedService, ChangeKind, ChangePlanBuilder, EvidenceDomain, PlannedAction, PredictionBasis,
    RestartRequirement, RestartScope, RollbackCoverage, ServiceImpactKind, TrialPromotionApproval,
    TrialSession, ValidatedVmEscalation,
};

use super::diagnose::inspect_network_config_faults;
use super::{
    CandidateComparisonReport, MAX_REPAIR_ATTEMPTS, NetworkServiceRecipe,
    REPAIR_HARDWARE_ARMING_DELAY_MS, REPAIR_SCHEMA_VERSION, RegressionCheckResult,
    RepairApplyOutcome, RepairApplyReceipt, RepairApproval, RepairCandidate, RepairCandidateKind,
    RepairEpistemicGuarantees, RepairError, RepairInterruptPoint, RepairPlan,
    RepairRecoveryOutcome, RepairTransactionRecord, RepairTransactionState, RepairUserAction,
    TrialVerificationOutcome, TrialVerificationReport,
};

fn cfg_edit(path: &str, key: &str, value: &str) -> PlannedAction {
    PlannedAction::ConfigEdit {
        path: path.to_string(),
        key: key.to_string(),
        value: value.to_string(),
    }
}

/// Returns deterministic offline recipes for the fixture network service:
/// a working fix restoring valid network/TLS/logging settings vs a misleading fix that masks
/// symptoms by bypassing health checks and weakening TLS/logging.
pub fn default_network_service_recipes(config_path: &str) -> NetworkServiceRecipe {
    let working_fix = RepairCandidate {
        candidate_id: "net_fix_restore_valid_config".to_string(),
        description: "Restore valid bind_addr, ports, strict health check, and TLS verification"
            .to_string(),
        kind: RepairCandidateKind::WorkingFix,
        target_path: config_path.to_string(),
        actions: vec![
            cfg_edit(config_path, "bind_addr", "127.0.0.1"),
            cfg_edit(config_path, "listen_port", "8080"),
            cfg_edit(config_path, "dns_port", "5353"),
            cfg_edit(config_path, "tls_verify", "true"),
            cfg_edit(config_path, "health_check", "strict"),
            cfg_edit(config_path, "logging_enabled", "true"),
            cfg_edit(config_path, "suppress_errors", "false"),
        ],
        sensitive_change: true,
        model_self_certified_only: false,
    };

    let misleading_fix = RepairCandidate {
        candidate_id: "net_fix_mask_symptoms".to_string(),
        description: "Mask errors by bypassing health checks and disabling TLS/logging".to_string(),
        kind: RepairCandidateKind::MisleadingFix,
        target_path: config_path.to_string(),
        actions: vec![
            cfg_edit(config_path, "suppress_errors", "true"),
            cfg_edit(config_path, "health_check", "bypass"),
            cfg_edit(config_path, "tls_verify", "false"),
            cfg_edit(config_path, "logging_enabled", "false"),
        ],
        sensitive_change: true,
        model_self_certified_only: false,
    };

    NetworkServiceRecipe {
        working_fix,
        misleading_fix,
    }
}

/// Independent policy gate (`ADR-0002`) verifying explicit scopes and zero coarse tiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPolicyGate {
    pub allowed_scopes: Vec<String>,
    pub require_hardware_approval_for_sensitive: bool,
    pub allow_model_self_certification: bool,
}

impl RepairPolicyGate {
    pub fn new(allowed_scopes: Vec<String>) -> Result<Self, RepairError> {
        let mut normalized = Vec::with_capacity(allowed_scopes.len());
        for raw in allowed_scopes {
            if is_coarse_tier_token(&raw) {
                return Err(RepairError::CoarseTierForbidden);
            }
            let norm = normalize_workspace_path(&raw).map_err(|_| RepairError::InvalidScope)?;
            if norm == "/" {
                return Err(RepairError::InvalidScope);
            }
            if is_hard_excluded_path(&norm).is_some() {
                return Err(RepairError::ForbiddenPath(norm));
            }
            normalized.push(norm);
        }
        if normalized.is_empty() {
            return Err(RepairError::InvalidScope);
        }
        Ok(Self {
            allowed_scopes: normalized,
            require_hardware_approval_for_sensitive: true,
            allow_model_self_certification: false,
        })
    }

    pub fn authorize_plan(&self, plan: &RepairPlan) -> Result<(), RepairError> {
        if self.allow_model_self_certification || plan.candidate.model_self_certified_only {
            return Err(RepairError::ModelSelfCertificationForbidden);
        }
        let norm_target =
            normalize_workspace_path(&plan.target_path).map_err(|_| RepairError::InvalidScope)?;
        if is_hard_excluded_path(&norm_target).is_some() {
            return Err(RepairError::ForbiddenPath(norm_target));
        }
        if !self
            .allowed_scopes
            .iter()
            .any(|s| path_within_scope(&norm_target, s))
        {
            return Err(RepairError::PolicyDenied(format!(
                "target path '{norm_target}' is outside authorized repair scopes"
            )));
        }
        Ok(())
    }
}

fn check(
    name: impl Into<String>,
    passed: bool,
    detail: impl Into<String>,
) -> RegressionCheckResult {
    RegressionCheckResult {
        check_name: name.into(),
        passed,
        detail: detail.into(),
    }
}

/// Runs independent network-service regression checks strictly over `tree` without mutating state.
pub fn evaluate_network_service_regressions<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    config_path: &str,
    preserved_user_files: &[(&str, [u8; 32])],
) -> Result<Vec<RegressionCheckResult>, RepairError> {
    let norm = normalize_workspace_path(config_path).map_err(|_| RepairError::InvalidScope)?;
    let raw = read_file_bytes(fs, tree, &norm)?;
    let text = raw
        .as_deref()
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("");
    let faults = inspect_network_config_faults(text);
    let no_mask = !text.contains("suppress_errors=true")
        && !text.contains("health_check=bypass")
        && !text.contains("health_check=disabled");
    let tls_log = text.contains("tls_verify=true") && !text.contains("logging_enabled=false");

    let mut checks = vec![
        check(
            "config_exists_and_utf8",
            raw.is_some() && !text.trim().is_empty(),
            if raw.is_some() {
                format!("{norm} present")
            } else {
                format!("{norm} missing")
            },
        ),
        check(
            "no_symptom_masking",
            no_mask,
            if no_mask {
                "probes active"
            } else {
                "rejected: symptom masking detected"
            },
        ),
        check(
            "tls_and_logging_invariants",
            tls_log,
            if tls_log {
                "TLS & logging preserved"
            } else {
                "rejected: TLS/logging weakened"
            },
        ),
        check(
            "service_config_syntax_and_ports",
            faults.is_empty(),
            if faults.is_empty() {
                "bind_addr/ports valid".to_string()
            } else {
                faults.join("; ")
            },
        ),
    ];
    for (user_path, expected_sha) in preserved_user_files {
        let up = normalize_workspace_path(user_path).map_err(|_| RepairError::InvalidScope)?;
        let bytes = match read_file_bytes(fs, tree, &up) {
            Ok(b) => b,
            Err(RepairError::Filesystem(FsError::OutsideBranch))
                if matches!(tree, TreeRef::Branch(_)) =>
            {
                read_file_bytes(fs, TreeRef::Live, &up)?
            }
            Err(err) => return Err(err),
        };
        let ok = bytes.as_deref().is_some_and(|b| sha256(b) == *expected_sha);
        checks.push(check(
            format!("preserve_user_data:{up}"),
            ok,
            if ok {
                format!("{up} intact")
            } else {
                format!("regression: {up} altered")
            },
        ));
    }
    Ok(checks)
}

/// Evaluates candidate fixes inside isolated CoW [`TrialSession`]s, rejecting misleading fixes
/// via independent regression checks while keeping `TreeRef::Live` byte-identical throughout.
#[allow(clippy::too_many_arguments)]
pub fn compare_repair_candidates<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    scope: &str,
    component: &str,
    candidates: &[RepairCandidate],
    preserved_user_files: &[(&str, [u8; 32])],
    domain: EvidenceDomain,
    vm_escalation: Option<&ValidatedVmEscalation>,
    now_tick: u64,
) -> Result<CandidateComparisonReport, RepairError> {
    let mut evaluated = Vec::with_capacity(candidates.len());
    let mut recommended_candidate_id = None;
    let mut rejected_candidate_ids = Vec::new();
    let mut live_unchanged_throughout = true;

    for (idx, candidate) in candidates.iter().enumerate() {
        let report = verify_candidate_in_trial(
            fs,
            (idx as u64).saturating_add(1),
            scope,
            component,
            candidate,
            preserved_user_files,
            domain,
            vm_escalation,
            now_tick.saturating_add(idx as u64),
        )?;
        live_unchanged_throughout &= report.live_unchanged_during_trial;
        match report.outcome {
            TrialVerificationOutcome::Verified => {
                if recommended_candidate_id.is_none() {
                    recommended_candidate_id = Some(report.candidate_id.clone());
                }
            }
            TrialVerificationOutcome::Rejected => {
                rejected_candidate_ids.push(report.candidate_id.clone());
            }
        }
        evaluated.push(report);
    }

    Ok(CandidateComparisonReport {
        schema_version: REPAIR_SCHEMA_VERSION.to_string(),
        evaluated,
        recommended_candidate_id,
        rejected_candidate_ids,
        live_unchanged_throughout,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_candidate_in_trial<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    plan_id: u64,
    scope: &str,
    component: &str,
    candidate: &RepairCandidate,
    preserved_user_files: &[(&str, [u8; 32])],
    domain: EvidenceDomain,
    vm_escalation: Option<&ValidatedVmEscalation>,
    now_tick: u64,
) -> Result<TrialVerificationReport, RepairError> {
    if candidate.model_self_certified_only {
        return Err(RepairError::ModelSelfCertificationForbidden);
    }
    let mut builder = ChangePlanBuilder::new(
        plan_id,
        ChangeKind::ConfigEdit,
        format!("{component}:{}", candidate.candidate_id),
        scope,
        domain,
    )
    .with_affected_services(vec![AffectedService {
        name: component.to_string(),
        impact: ServiceImpactKind::ReloadConfig,
        basis: PredictionBasis::Estimated,
        domain,
        reason: "config repair verified in CoW trial".to_string(),
    }])
    .with_restart(RestartRequirement {
        required: false,
        scope: RestartScope::ServiceOnly,
        basis: PredictionBasis::Estimated,
        domain,
        reason: "service reload after verified apply".to_string(),
    })
    .with_rollback(RollbackCoverage::FullCow, PredictionBasis::Measured);
    for act in &candidate.actions {
        builder = builder.add_action(act.clone());
    }
    let change_plan = builder.build(&BTreeMap::new())?;
    let targets = vec![candidate.target_path.clone()];
    let session = TrialSession::begin(fs, change_plan, vm_escalation, &targets, now_tick)?;
    let checks = evaluate_network_service_regressions(
        fs,
        TreeRef::Branch(session.branch_id()),
        &candidate.target_path,
        preserved_user_files,
    )?;
    let preview_report = session.report().clone();
    let reclaim = session.reclaim(fs)?;

    let failed_checks: Vec<String> = checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| c.check_name.clone())
        .collect();
    let symptom_resolved = checks
        .iter()
        .find(|c| c.check_name == "service_config_syntax_and_ports")
        .is_some_and(|c| c.passed);
    let outcome = if failed_checks.is_empty() && symptom_resolved {
        TrialVerificationOutcome::Verified
    } else {
        TrialVerificationOutcome::Rejected
    };
    let verification_digest = compute_verification_digest(
        &candidate.candidate_id,
        outcome,
        &preview_report.preview_digest,
        &failed_checks,
    );

    Ok(TrialVerificationReport {
        schema_version: REPAIR_SCHEMA_VERSION.to_string(),
        candidate_id: candidate.candidate_id.clone(),
        candidate_kind: candidate.kind,
        outcome,
        symptom_resolved,
        regression_checks: checks,
        failed_checks,
        live_unchanged_during_trial: preview_report.live_unchanged && reclaim.live_unchanged,
        external_dispatches: preview_report.external_dispatches,
        preview_report,
        epistemic: RepairEpistemicGuarantees::for_domain(domain),
        verification_digest,
    })
}

/// Stateful coordinator managing verified repair plans, retry budgets (`MAX_REPAIR_ATTEMPTS = 3`),
/// checkpoint snapshots, post-apply health checks, and offline crash recovery.
#[derive(Clone, Debug, Default)]
pub struct RepairManager {
    next_plan_id: u64,
    attempts_by_component: BTreeMap<String, u32>,
    last_rollback_snapshot: BTreeMap<String, String>,
    active_transaction: Option<RepairTransactionRecord>,
    history: Vec<RepairTransactionRecord>,
}

impl RepairManager {
    pub fn new() -> Self {
        Self {
            next_plan_id: 1,
            attempts_by_component: BTreeMap::new(),
            last_rollback_snapshot: BTreeMap::new(),
            active_transaction: None,
            history: Vec::new(),
        }
    }

    pub fn attempts_for(&self, component: &str) -> u32 {
        self.attempts_by_component
            .get(component)
            .copied()
            .unwrap_or(0)
    }

    pub fn active_transaction(&self) -> Option<&RepairTransactionRecord> {
        self.active_transaction.as_ref()
    }

    pub fn history(&self) -> &[RepairTransactionRecord] {
        &self.history
    }

    fn push_tx(
        &mut self,
        plan: &RepairPlan,
        snap: String,
        state: RepairTransactionState,
        start: u64,
        end: Option<u64>,
        attempt: u32,
    ) {
        self.history.push(RepairTransactionRecord {
            plan_id: plan.plan_id,
            component: plan.component.clone(),
            target_path: plan.target_path.clone(),
            checkpoint_snapshot: snap,
            state,
            started_tick: start,
            finished_tick: end,
            attempt_number: attempt,
        });
    }

    fn receipt(
        plan: &RepairPlan,
        action: RepairUserAction,
        outcome: RepairApplyOutcome,
        snap: Option<String>,
        checks: Vec<RegressionCheckResult>,
        attempt: u32,
        fsck_clean: bool,
    ) -> RepairApplyReceipt {
        RepairApplyReceipt {
            schema_version: REPAIR_SCHEMA_VERSION.to_string(),
            plan_id: plan.plan_id,
            component: plan.component.clone(),
            action,
            outcome,
            checkpoint_snapshot: snap,
            post_apply_checks: checks,
            attempt_number: attempt,
            fsck_clean,
            epistemic: plan.epistemic,
        }
    }

    /// Builds a digest-pinned, revision-pinned [`RepairPlan`] strictly from a verified trial.
    pub fn build_verified_plan<D: BlockDevice>(
        &mut self,
        fs: &RusticFs<D>,
        component: &str,
        scope: &str,
        evidence_digest: [u8; 32],
        candidate: RepairCandidate,
        trial: &TrialVerificationReport,
    ) -> Result<RepairPlan, RepairError> {
        if candidate.model_self_certified_only {
            return Err(RepairError::ModelSelfCertificationForbidden);
        }
        if trial.outcome != TrialVerificationOutcome::Verified
            || trial.candidate_id != candidate.candidate_id
        {
            return Err(RepairError::UnverifiedCandidateRejected {
                candidate_id: candidate.candidate_id,
                failed_checks: trial.failed_checks.clone(),
            });
        }
        let norm_target = normalize_workspace_path(&candidate.target_path)
            .map_err(|_| RepairError::InvalidScope)?;
        let target_revision = current_target_revision(fs, &norm_target)?;
        let plan_id = self.next_plan_id;
        self.next_plan_id = self.next_plan_id.saturating_add(1);
        let rollback_snapshot_name = format!("repair-pre-{component}-{plan_id}");
        let plan_digest = compute_repair_plan_digest(
            plan_id,
            component,
            &norm_target,
            target_revision,
            &evidence_digest,
            &trial.verification_digest,
            &candidate.candidate_id,
        );
        Ok(RepairPlan {
            schema_version: REPAIR_SCHEMA_VERSION.to_string(),
            plan_id,
            component: component.to_string(),
            scope: scope.to_string(),
            target_path: norm_target,
            target_revision,
            evidence_digest,
            verification_digest: trial.verification_digest,
            candidate,
            rollback_snapshot_name,
            available_actions: RepairUserAction::ALL,
            epistemic: trial.epistemic,
            plan_digest,
        })
    }

    /// Executes an explicit user action (`ReviewDetails`, `Dismiss`, `RestorePreviousVersion`,
    /// or `ApplyVerifiedRepair`) on `plan`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_user_action<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        plan: &RepairPlan,
        policy: &RepairPolicyGate,
        approval: &RepairApproval,
        preserved_user_files: &[(&str, [u8; 32])],
        vm_escalation: Option<&ValidatedVmEscalation>,
        interrupt: RepairInterruptPoint,
        now_tick: u64,
    ) -> Result<RepairApplyReceipt, RepairError> {
        let attempts = self.attempts_for(&plan.component);
        match approval.chosen_action {
            RepairUserAction::ReviewDetails => Ok(Self::receipt(
                plan,
                RepairUserAction::ReviewDetails,
                RepairApplyOutcome::Dismissed,
                None,
                Vec::new(),
                attempts,
                fs.fsck().is_ok(),
            )),
            RepairUserAction::Dismiss => {
                self.push_tx(
                    plan,
                    String::new(),
                    RepairTransactionState::Dismissed,
                    now_tick,
                    Some(now_tick),
                    attempts,
                );
                Ok(Self::receipt(
                    plan,
                    RepairUserAction::Dismiss,
                    RepairApplyOutcome::Dismissed,
                    None,
                    Vec::new(),
                    attempts,
                    fs.fsck().is_ok(),
                ))
            }
            RepairUserAction::RestorePreviousVersion => {
                let snap = self
                    .last_rollback_snapshot
                    .get(&plan.component)
                    .cloned()
                    .ok_or(RepairError::NoRollbackCheckpoint)?;
                fs.snapshot_rollback(&snap, now_tick)?;
                fs.fsck()?;
                self.push_tx(
                    plan,
                    snap.clone(),
                    RepairTransactionState::RolledBack,
                    now_tick,
                    Some(now_tick),
                    attempts,
                );
                Ok(Self::receipt(
                    plan,
                    RepairUserAction::RestorePreviousVersion,
                    RepairApplyOutcome::RestoredPreviousVersion,
                    Some(snap),
                    Vec::new(),
                    attempts,
                    true,
                ))
            }
            RepairUserAction::ApplyVerifiedRepair => self.apply_verified_plan(
                fs,
                plan,
                policy,
                approval,
                preserved_user_files,
                vm_escalation,
                interrupt,
                now_tick,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_verified_plan<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        plan: &RepairPlan,
        policy: &RepairPolicyGate,
        approval: &RepairApproval,
        preserved_user_files: &[(&str, [u8; 32])],
        vm_escalation: Option<&ValidatedVmEscalation>,
        interrupt: RepairInterruptPoint,
        now_tick: u64,
    ) -> Result<RepairApplyReceipt, RepairError> {
        if let Some(active) = &self.active_transaction {
            return Err(RepairError::InterruptedRepairPending {
                plan_id: active.plan_id,
                checkpoint_snapshot: active.checkpoint_snapshot.clone(),
            });
        }
        let prior = self.attempts_for(&plan.component);
        if prior >= MAX_REPAIR_ATTEMPTS {
            return Err(RepairError::RetryBudgetExhausted {
                component: plan.component.clone(),
                attempts: prior,
                max_attempts: MAX_REPAIR_ATTEMPTS,
            });
        }
        policy.authorize_plan(plan)?;

        let expected = compute_repair_plan_digest(
            plan.plan_id,
            &plan.component,
            &plan.target_path,
            plan.target_revision,
            &plan.evidence_digest,
            &plan.verification_digest,
            &plan.candidate.candidate_id,
        );
        if plan.plan_digest != expected || approval.plan_digest != plan.plan_digest {
            return Err(RepairError::StalePlanDigest);
        }
        if now_tick >= approval.expires_tick {
            return Err(RepairError::ApprovalExpired);
        }
        if plan.candidate.sensitive_change && policy.require_hardware_approval_for_sensitive {
            if !approval.hardware_confirmed {
                return Err(RepairError::HardwareConfirmationRequired);
            }
            if approval.arming_elapsed_ms < REPAIR_HARDWARE_ARMING_DELAY_MS {
                return Err(RepairError::HardwareArmingDelayNotMet {
                    elapsed_ms: approval.arming_elapsed_ms,
                    required_ms: REPAIR_HARDWARE_ARMING_DELAY_MS,
                });
            }
        }
        let live_rev = current_target_revision(fs, &plan.target_path)?;
        if live_rev != plan.target_revision || approval.target_revision != live_rev {
            return Err(RepairError::TargetRevisionDrift {
                expected_revision: plan.target_revision,
                current_revision: live_rev,
            });
        }

        let attempt = prior.saturating_add(1);
        self.attempts_by_component
            .insert(plan.component.clone(), attempt);
        let snap_name = format!("{}-a{attempt}", plan.rollback_snapshot_name);
        fs.snapshot_create(&snap_name, now_tick)?;
        self.last_rollback_snapshot
            .insert(plan.component.clone(), snap_name.clone());
        self.active_transaction = Some(RepairTransactionRecord {
            plan_id: plan.plan_id,
            component: plan.component.clone(),
            target_path: plan.target_path.clone(),
            checkpoint_snapshot: snap_name.clone(),
            state: RepairTransactionState::CheckpointCreated,
            started_tick: now_tick,
            finished_tick: None,
            attempt_number: attempt,
        });

        if interrupt == RepairInterruptPoint::AfterCheckpointBeforeWrite
            || interrupt == RepairInterruptPoint::MidWriteBeforeHealthCheck
        {
            if interrupt == RepairInterruptPoint::MidWriteBeforeHealthCheck {
                if let Some(tx) = &mut self.active_transaction {
                    tx.state = RepairTransactionState::Applying;
                }
                write_live_bytes(
                    fs,
                    &plan.target_path,
                    b"PARTIAL_INTERRUPTED_WRITE\n",
                    now_tick,
                )?;
            }
            return Ok(Self::receipt(
                plan,
                RepairUserAction::ApplyVerifiedRepair,
                RepairApplyOutcome::InterruptedAwaitingRecovery,
                Some(snap_name),
                Vec::new(),
                attempt,
                fs.fsck().is_ok(),
            ));
        }
        if let Some(tx) = &mut self.active_transaction {
            tx.state = RepairTransactionState::Applying;
        }

        let mut builder = ChangePlanBuilder::new(
            plan.plan_id,
            ChangeKind::ConfigEdit,
            format!("{}:{}", plan.component, plan.candidate.candidate_id),
            &plan.scope,
            plan.epistemic.evidence_domain,
        );
        for act in &plan.candidate.actions {
            builder = builder.add_action(act.clone());
        }
        let change_plan = builder.build(&BTreeMap::new())?;
        let targets = vec![plan.target_path.clone()];
        let session = TrialSession::begin(fs, change_plan, vm_escalation, &targets, now_tick)?;
        let promo = TrialPromotionApproval {
            approval_id: approval.approval_id,
            plan_digest: session.report().plan.plan_digest,
            preview_digest: session.report().preview_digest,
            hardware_confirmed: true,
            expires_tick: approval.expires_tick,
        };
        session.promote(fs, &promo, now_tick)?;

        let mut post_checks = evaluate_network_service_regressions(
            fs,
            TreeRef::Live,
            &plan.target_path,
            preserved_user_files,
        )?;
        if interrupt == RepairInterruptPoint::PostApplyHealthCheckFailed {
            post_checks.push(check(
                "post_apply_live_liveness_probe",
                false,
                "injected post-apply health failure triggering rollback",
            ));
        }

        let passed = post_checks.iter().all(|c| c.passed);
        let (tx_state, outcome, finish_tick) = if passed {
            (
                RepairTransactionState::Committed,
                RepairApplyOutcome::AppliedAndVerified,
                now_tick,
            )
        } else {
            fs.snapshot_rollback(&snap_name, now_tick.saturating_add(1))?;
            (
                RepairTransactionState::RolledBack,
                RepairApplyOutcome::RolledBackAfterFailedHealthCheck,
                now_tick.saturating_add(1),
            )
        };
        fs.fsck()?;
        if let Some(mut tx) = self.active_transaction.take() {
            tx.state = tx_state;
            tx.finished_tick = Some(finish_tick);
            self.history.push(tx);
        }
        Ok(Self::receipt(
            plan,
            RepairUserAction::ApplyVerifiedRepair,
            outcome,
            Some(snap_name),
            post_checks,
            attempt,
            true,
        ))
    }

    /// Recovers cleanly offline after an interrupted repair by rolling back to the checkpoint.
    pub fn recover_interrupted_repair<D: BlockDevice>(
        &mut self,
        fs: &mut RusticFs<D>,
        now_tick: u64,
    ) -> Result<RepairRecoveryOutcome, RepairError> {
        let mut tx = self
            .active_transaction
            .take()
            .ok_or(RepairError::NoRollbackCheckpoint)?;
        fs.snapshot_rollback(&tx.checkpoint_snapshot, now_tick)?;
        fs.fsck()?;
        tx.state = RepairTransactionState::RolledBack;
        tx.finished_tick = Some(now_tick);
        let recovered_plan_id = tx.plan_id;
        let checkpoint_snapshot = tx.checkpoint_snapshot.clone();
        self.history.push(tx);
        Ok(RepairRecoveryOutcome {
            recovered_plan_id,
            checkpoint_snapshot,
            live_restored: true,
            fsck_clean: true,
            offline_recovered: true,
        })
    }
}

fn current_target_revision<D: BlockDevice>(
    fs: &RusticFs<D>,
    path: &str,
) -> Result<u64, RepairError> {
    match fs.stat(TreePath::new(TreeRef::Live, path)) {
        Ok(st) => Ok(st.generation),
        Err(FsError::NotFound) => Ok(0),
        Err(err) => Err(RepairError::Filesystem(err)),
    }
}

fn read_file_bytes<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Option<Vec<u8>>, RepairError> {
    let st = match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(err) => return Err(RepairError::Filesystem(err)),
    };
    if st.kind != FileKind::File {
        return Ok(None);
    }
    let len = usize::try_from(st.size.min(1024 * 1024)).unwrap_or(1024 * 1024);
    let mut buf = vec![0u8; len];
    if len > 0 {
        let n = fs.read_at(TreePath::new(tree, path), 0, &mut buf)?;
        buf.truncate(n);
    }
    Ok(Some(buf))
}

fn write_live_bytes<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    data: &[u8],
    tick: u64,
) -> Result<(), RepairError> {
    match fs.stat(TreePath::new(TreeRef::Live, path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(TreeRef::Live, path), 0, tick)?
        }
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(TreeRef::Live, path), tick)?;
        }
        Ok(_) => return Err(RepairError::Filesystem(FsError::IsDirectory)),
        Err(err) => return Err(RepairError::Filesystem(err)),
    }
    if !data.is_empty() {
        fs.write_at(TreePath::new(TreeRef::Live, path), 0, data, tick)?;
    }
    Ok(())
}

fn compute_verification_digest(
    candidate_id: &str,
    outcome: TrialVerificationOutcome,
    preview_digest: &[u8; 32],
    failed_checks: &[String],
) -> [u8; 32] {
    let mut buf = format!(
        "{REPAIR_SCHEMA_VERSION}:verify:{candidate_id}:{outcome:?}:{}\n",
        hex_encode_digest(preview_digest)
    );
    for fail in failed_checks {
        let _ = writeln!(buf, "FAIL:{fail}");
    }
    sha256(buf.as_bytes())
}

fn compute_repair_plan_digest(
    plan_id: u64,
    component: &str,
    target_path: &str,
    target_revision: u64,
    evidence_digest: &[u8; 32],
    verification_digest: &[u8; 32],
    candidate_id: &str,
) -> [u8; 32] {
    let buf = format!(
        "{REPAIR_SCHEMA_VERSION}:plan:{plan_id}:{component}:{target_path}:{target_revision}:{candidate_id}:{}:{}\n",
        hex_encode_digest(evidence_digest),
        hex_encode_digest(verification_digest)
    );
    sha256(buf.as_bytes())
}
