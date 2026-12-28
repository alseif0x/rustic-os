// SPDX-License-Identifier: Apache-2.0
//! Allowlisted Zero-Egress Copy-on-Write What-If Replay over real `RusticFS` branches (`#355`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, `ADR-0008`):
//! - Pins the [`RecoveryPlan`], base revisions, and required preimage inputs before forking.
//! - Materializes candidate state strictly inside a disposable `RusticFS` CoW branch
//!   (`RusticFs::branch_create`), leaving live workspace files 100% unchanged during preview.
//! - Executes ONLY registered, version-matched allowlisted [`ReplayAdapter`] implementations
//!   under [`ReplaySandboxPolicy`] (`egress_allowed = false`, `live_device_access = false`,
//!   `credentials_present = false`, `background_dispatch = false`).
//! - Enforces double-run determinism verification (`run 0 == run 1`), zero external dispatches
//!   during preview ([`ExternalEffectCounter`]), cancellation/timeout, branch quota handling,
//!   and clean branch reclamation (`branch_drop` + restart cleanup).

mod adapters;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_rusticfs::{
    BlockDevice, BranchId, BranchState, Error as FsError, RusticFs, TreePath, TreeRef,
};

use crate::fixture5::{
    SmokeTestReport, compute_tree_digest, read_fs_file, read_workspace_tree, run_smoke_test_fs,
    workspace_path, write_fs_file,
};
use crate::impact::{
    DiagnosticKind, ImpactClass, ObjectRevKey, RecoveryPlan, compute_plan_digest,
    detect_base_drift_on_fs,
};

pub use adapters::{
    AdapterContext, AdapterOutput, CompensationProposal, ExternalDispatchRecord,
    ExternalEffectCounter, Fixture5RenderBundleAdapter, ReplayAdapter, ReplayAdapterRegistry,
    ReplayAdapterSpec, ReplayControl, ReplayError, ReplaySandboxPolicy,
};

/// Stable versioned schema identifier for What-If preview manifests (`#355`).
pub const WHATIF_MANIFEST_SCHEMA_VERSION: &str = "continuum-whatif-v1";

/// Outcome recorded per operation during What-If replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReplayOpOutcome {
    Preserved,
    RestoredPreimage,
    DeletedCreatedFile,
    RecomputedDeterministic,
    SkippedIrreversibleProposedCompensation,
}

/// Per-operation diagnostic emitted in [`WhatIfPreviewResult`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayOpDiagnostic {
    pub op_id: String,
    pub outcome: ReplayOpOutcome,
    pub adapter_id: Option<String>,
    pub adapter_version: Option<String>,
    pub determinism_verified: bool,
    pub steps_used: usize,
    pub output_digests: BTreeMap<String, [u8; 32]>,
    pub detail: String,
}

/// Kind of difference between live workspace and What-If candidate branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WhatIfDiffKind {
    Added,
    Removed,
    Modified,
    Preserved,
}

/// One structured path diff entry comparing live vs. candidate workspace trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhatIfDiffEntry {
    pub rel_path: String,
    pub kind: WhatIfDiffKind,
    pub live_digest: Option<[u8; 32]>,
    pub candidate_digest: Option<[u8; 32]>,
}

/// Content-hashed manifest of a disposable What-If candidate branch (`continuum-whatif-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhatIfManifest {
    pub schema_version: String,
    pub plan_id: u64,
    pub plan_digest: [u8; 32],
    pub branch_id: BranchId,
    pub scope: String,
    pub live_tree_digest: [u8; 32],
    pub candidate_tree_digest: [u8; 32],
    pub candidate_file_digests: BTreeMap<String, [u8; 32]>,
    pub manifest_digest: [u8; 32],
}

/// Complete read-only preview output from [`execute_whatif_replay`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhatIfPreviewResult {
    pub manifest: WhatIfManifest,
    pub branch_id: BranchId,
    pub diagnostics: Vec<ReplayOpDiagnostic>,
    pub live_smoke: SmokeTestReport,
    pub candidate_smoke: SmokeTestReport,
    pub diff: Vec<WhatIfDiffEntry>,
    pub branch_change_count: usize,
    pub compensation_proposals: Vec<CompensationProposal>,
    pub preview_external_dispatches: u64,
    pub live_unchanged: bool,
    pub auto_promotable: bool,
}

/// Summary returned by [`cleanup_abandoned_branches_after_restart`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchCleanupReport {
    pub reclaimed_branch_ids: Vec<BranchId>,
    pub skipped_branch_ids: Vec<BranchId>,
    pub remaining_branch_ids: Vec<BranchId>,
    pub live_fsck_clean: bool,
}

/// Executes an isolated, zero-egress, allowlisted What-If replay over a real `RusticFs<D>` CoW
/// branch without modifying any live workspace file.
#[allow(clippy::too_many_arguments)]
pub fn execute_whatif_replay<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    plan: &RecoveryPlan,
    preimage_store: &BTreeMap<ObjectRevKey, Vec<u8>>,
    registry: &ReplayAdapterRegistry,
    sandbox: ReplaySandboxPolicy,
    control: ReplayControl,
    external_counter: &mut ExternalEffectCounter,
) -> Result<WhatIfPreviewResult, ReplayError> {
    sandbox.validate_strict()?;
    if compute_plan_digest(plan) != plan.plan_digest {
        return Err(ReplayError::PlanDigestMismatch);
    }

    let mut has_irreversible_external = false;
    if !plan.complete || plan.truncated || plan.has_restricted_dependency {
        return Err(ReplayError::PlanNotReplayable(
            "plan is incomplete, truncated, or contains restricted dependencies".into(),
        ));
    }
    for diag in &plan.diagnostics {
        if diag.kind == DiagnosticKind::IrreversibleExternalEffect {
            has_irreversible_external = true;
        } else {
            return Err(ReplayError::PlanNotReplayable(format!(
                "blocking diagnostic [{}] on {}",
                diag.kind.as_str(),
                diag.op_id
            )));
        }
    }
    if has_irreversible_external && !control.allow_local_preview_with_compensation {
        return Err(ReplayError::ExternalSideEffectForbidden);
    }

    let drift = detect_base_drift_on_fs(plan, fs)?;
    if drift.drifted {
        let paths = drift.entries.into_iter().map(|e| e.path).collect();
        return Err(ReplayError::BaseDriftDetected(paths));
    }

    for entry in &plan.entries {
        if entry.classification == ImpactClass::Remove {
            for target in &entry.restore_targets {
                if let Some(key) = target.preimage_key {
                    let bytes = preimage_store
                        .get(&key)
                        .ok_or_else(|| ReplayError::MissingPreimage(target.path.clone()))?;
                    if let Some(expected_dig) = target.preimage_digest
                        && sha256(bytes) != expected_dig
                    {
                        return Err(ReplayError::PreimageDigestMismatch(target.path.clone()));
                    }
                }
            }
        }
    }

    let live_before_map = read_workspace_tree(fs, TreeRef::Live, &plan.scope)?;
    let live_before_digest = compute_tree_digest(&live_before_map);
    let live_smoke = run_smoke_test_fs(fs, TreeRef::Live, &plan.scope)?;

    let branch_info = match fs.branch_create(&plan.scope, control.start_tick) {
        Ok(info) => info,
        Err(FsError::QuotaExceeded) => {
            return Err(ReplayError::BranchQuotaExceeded {
                reclaimed_branch: false,
            });
        }
        Err(err) => return Err(ReplayError::Fs(err)),
    };
    let branch_id = branch_info.id;
    let branch_tree = TreeRef::Branch(branch_id);

    let dispatches_before = external_counter.preview_dispatches();
    external_counter.begin_preview();
    let exec_result = run_replay_steps_in_branch(
        fs,
        branch_id,
        branch_tree,
        plan,
        preimage_store,
        registry,
        sandbox,
        control,
        external_counter,
        &live_before_map,
        live_before_digest,
        live_smoke,
        has_irreversible_external,
    );
    external_counter.end_preview();

    match exec_result {
        Ok(mut preview) => {
            let preview_dispatches = external_counter
                .preview_dispatches()
                .saturating_sub(dispatches_before);
            if preview_dispatches != 0 {
                let _ = fs.branch_drop(branch_id);
                return Err(ReplayError::ExternalSideEffectForbidden);
            }
            preview.preview_external_dispatches = preview_dispatches;
            Ok(preview)
        }
        Err(err) => {
            let reclaimed = fs.branch_drop(branch_id).is_ok();
            Err(annotate_reclaimed(err, reclaimed))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_replay_steps_in_branch<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    branch_id: BranchId,
    branch_tree: TreeRef,
    plan: &RecoveryPlan,
    preimage_store: &BTreeMap<ObjectRevKey, Vec<u8>>,
    registry: &ReplayAdapterRegistry,
    sandbox: ReplaySandboxPolicy,
    control: ReplayControl,
    external_counter: &mut ExternalEffectCounter,
    live_before_map: &BTreeMap<String, Vec<u8>>,
    live_before_digest: [u8; 32],
    live_smoke: SmokeTestReport,
    has_irreversible_external: bool,
) -> Result<WhatIfPreviewResult, ReplayError> {
    let mut step_counter = 0usize;
    let mut current_tick = control.start_tick;
    let mut diagnostics = Vec::new();
    let mut compensation_proposals = Vec::new();

    let mut ordered_entries = plan.entries.clone();
    ordered_entries.sort_by_key(|e| e.seq);

    for entry in &ordered_entries {
        match entry.classification {
            ImpactClass::Preserve => {
                diagnostics.push(ReplayOpDiagnostic {
                    op_id: entry.op_id.clone(),
                    outcome: ReplayOpOutcome::Preserved,
                    adapter_id: entry.adapter_id.clone(),
                    adapter_version: entry.adapter_version.clone(),
                    determinism_verified: true,
                    steps_used: 0,
                    output_digests: BTreeMap::new(),
                    detail: "Preserved unchanged in candidate branch.".into(),
                });
            }
            ImpactClass::Remove => {
                advance_control(&mut step_counter, &mut current_tick, control)?;
                let mut out_digests = BTreeMap::new();
                let mut outcome = ReplayOpOutcome::RestoredPreimage;
                for target in &entry.restore_targets {
                    if let Some(key) = target.preimage_key {
                        let pre_bytes = preimage_store
                            .get(&key)
                            .ok_or_else(|| ReplayError::MissingPreimage(target.path.clone()))?;
                        write_branch_file_checked(
                            fs,
                            branch_tree,
                            &target.path,
                            pre_bytes,
                            current_tick,
                        )?;
                        out_digests.insert(target.path.clone(), sha256(pre_bytes));
                    } else {
                        match fs.unlink(TreePath::new(branch_tree, &target.path), current_tick) {
                            Ok(()) | Err(FsError::NotFound) => {}
                            Err(FsError::QuotaExceeded) => {
                                return Err(ReplayError::BranchQuotaExceeded {
                                    reclaimed_branch: false,
                                });
                            }
                            Err(err) => return Err(ReplayError::Fs(err)),
                        }
                        outcome = ReplayOpOutcome::DeletedCreatedFile;
                    }
                }
                diagnostics.push(ReplayOpDiagnostic {
                    op_id: entry.op_id.clone(),
                    outcome,
                    adapter_id: None,
                    adapter_version: None,
                    determinism_verified: true,
                    steps_used: 1,
                    output_digests: out_digests,
                    detail: "Restored target preimage inside disposable CoW branch.".into(),
                });
            }
            ImpactClass::Recompute => {
                advance_control(&mut step_counter, &mut current_tick, control)?;
                let adapter_id = entry
                    .adapter_id
                    .as_deref()
                    .ok_or_else(|| ReplayError::UnknownAdapter(entry.op_id.clone()))?;
                let adapter_ver = entry
                    .adapter_version
                    .as_deref()
                    .ok_or_else(|| ReplayError::UnknownAdapter(adapter_id.to_string()))?;
                let adapter = registry.resolve(adapter_id, adapter_ver)?;
                let spec = adapter.spec();

                let mut branch_inputs = BTreeMap::new();
                for rel in &spec.declared_inputs {
                    let abs = workspace_path(&plan.scope, rel);
                    let bytes = read_fs_file(fs, branch_tree, &abs)
                        .map_err(|_| ReplayError::MissingRequiredInput(abs.clone()))?;
                    branch_inputs.insert(rel.clone(), bytes);
                }

                // Double-run determinism check: run 0 vs run 1 over identical pinned branch inputs.
                let mut ctx0 = AdapterContext {
                    inputs: &branch_inputs,
                    run_index: 0,
                    max_steps: spec.max_steps,
                    sandbox,
                    external_counter,
                };
                let run0 = adapter.execute(&mut ctx0)?;
                validate_adapter_output(spec, &run0)?;

                advance_control(&mut step_counter, &mut current_tick, control)?;

                let mut ctx1 = AdapterContext {
                    inputs: &branch_inputs,
                    run_index: 1,
                    max_steps: spec.max_steps,
                    sandbox,
                    external_counter,
                };
                let run1 = adapter.execute(&mut ctx1)?;
                validate_adapter_output(spec, &run1)?;
                verify_deterministic_outputs(spec, &run0, &run1)?;

                let mut out_digests = BTreeMap::new();
                for (rel_out, bytes) in &run0.files {
                    let abs_out = workspace_path(&plan.scope, rel_out);
                    write_branch_file_checked(fs, branch_tree, &abs_out, bytes, current_tick)?;
                    out_digests.insert(abs_out, sha256(bytes));
                }

                diagnostics.push(ReplayOpDiagnostic {
                    op_id: entry.op_id.clone(),
                    outcome: ReplayOpOutcome::RecomputedDeterministic,
                    adapter_id: Some(spec.adapter_id.clone()),
                    adapter_version: Some(spec.version.clone()),
                    determinism_verified: true,
                    steps_used: run0.steps_used,
                    output_digests: out_digests,
                    detail: format!(
                        "Recomputed via {}@{} with verified double-run determinism (verifier={}).",
                        spec.adapter_id, spec.version, spec.verifier_id
                    ),
                });
            }
            ImpactClass::Blocked if has_irreversible_external => {
                let dest = entry
                    .external_destination
                    .clone()
                    .unwrap_or_else(|| "external_destination".into());
                compensation_proposals.push(CompensationProposal {
                    source_op_id: entry.op_id.clone(),
                    destination: dest.clone(),
                    proposed_action: format!(
                        "Draft separate follow-up compensation for {} to {} after fresh human review & approval.",
                        entry.op_id, dest
                    ),
                    requires_fresh_human_approval: true,
                    bundled_into_local_merge: false,
                });
                diagnostics.push(ReplayOpDiagnostic {
                    op_id: entry.op_id.clone(),
                    outcome: ReplayOpOutcome::SkippedIrreversibleProposedCompensation,
                    adapter_id: None,
                    adapter_version: None,
                    determinism_verified: true,
                    steps_used: 0,
                    output_digests: BTreeMap::new(),
                    detail:
                        "Irreversible external effect skipped (0 dispatches); separate compensation proposed."
                            .into(),
                });
            }
            other => {
                return Err(ReplayError::PlanNotReplayable(format!(
                    "operation {} has non-replayable class {}",
                    entry.op_id,
                    other.as_str()
                )));
            }
        }
    }

    let candidate_map = read_workspace_tree(fs, branch_tree, &plan.scope)?;
    let candidate_tree_digest = compute_tree_digest(&candidate_map);
    let candidate_smoke = run_smoke_test_fs(fs, branch_tree, &plan.scope)?;
    let branch_changes = fs.branch_changes(branch_id)?;

    let live_after_map = read_workspace_tree(fs, TreeRef::Live, &plan.scope)?;
    let live_after_digest = compute_tree_digest(&live_after_map);
    let live_unchanged =
        live_after_digest == live_before_digest && live_after_map == *live_before_map;

    let diff = build_structured_diff(live_before_map, &candidate_map);
    let candidate_file_digests: BTreeMap<String, [u8; 32]> = candidate_map
        .iter()
        .map(|(k, v)| (k.clone(), sha256(v)))
        .collect();

    let mut manifest = WhatIfManifest {
        schema_version: WHATIF_MANIFEST_SCHEMA_VERSION.to_string(),
        plan_id: plan.plan_id,
        plan_digest: plan.plan_digest,
        branch_id,
        scope: plan.scope.clone(),
        live_tree_digest: live_before_digest,
        candidate_tree_digest,
        candidate_file_digests,
        manifest_digest: [0u8; 32],
    };
    manifest.manifest_digest = compute_whatif_manifest_digest(&manifest);

    let auto_promotable = plan.auto_promotable
        && !has_irreversible_external
        && compensation_proposals.is_empty()
        && candidate_smoke.passed
        && live_unchanged;

    Ok(WhatIfPreviewResult {
        manifest,
        branch_id,
        diagnostics,
        live_smoke,
        candidate_smoke,
        diff,
        branch_change_count: branch_changes.len(),
        compensation_proposals,
        preview_external_dispatches: 0,
        live_unchanged,
        auto_promotable,
    })
}

/// Drops a disposable What-If preview branch and verifies `RusticFS` integrity (`fsck`),
/// leaving all live workspace files untouched.
pub fn reclaim_preview_branch<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    branch_id: BranchId,
) -> Result<(), ReplayError> {
    fs.branch_drop(branch_id)?;
    fs.fsck()?;
    Ok(())
}

/// Reclaims abandoned unmerged What-If branches after a simulated crash/restart while leaving
/// live files and merged branches completely untouched.
pub fn cleanup_abandoned_branches_after_restart<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    abandoned_branch_ids: &[BranchId],
) -> Result<BranchCleanupReport, ReplayError> {
    let mut reclaimed_branch_ids = Vec::new();
    let mut skipped_branch_ids = Vec::new();

    for &bid in abandoned_branch_ids {
        match fs.branch_info(bid) {
            Ok(info) if info.state != BranchState::Merged => {
                fs.branch_drop(bid)?;
                reclaimed_branch_ids.push(bid);
            }
            Ok(_) | Err(FsError::NotFound) => {
                skipped_branch_ids.push(bid);
            }
            Err(err) => return Err(ReplayError::Fs(err)),
        }
    }

    fs.fsck()?;
    let remaining_branch_ids = fs.branch_ids();
    Ok(BranchCleanupReport {
        reclaimed_branch_ids,
        skipped_branch_ids,
        remaining_branch_ids,
        live_fsck_clean: true,
    })
}

fn advance_control(
    step_counter: &mut usize,
    current_tick: &mut u64,
    control: ReplayControl,
) -> Result<(), ReplayError> {
    *step_counter = step_counter.saturating_add(1);
    *current_tick = current_tick.saturating_add(control.ticks_per_step.max(1));

    if let Some(cancel_step) = control.cancel_at_step
        && *step_counter >= cancel_step
    {
        return Err(ReplayError::Cancelled {
            step: *step_counter,
            reclaimed_branch: false,
        });
    }
    let elapsed = current_tick.saturating_sub(control.start_tick);
    if elapsed > control.timeout_ticks || *step_counter > control.max_total_steps {
        return Err(ReplayError::TimedOut {
            elapsed_ticks: elapsed,
            reclaimed_branch: false,
        });
    }
    Ok(())
}

fn write_branch_file_checked<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    path: &str,
    bytes: &[u8],
    tick: u64,
) -> Result<(), ReplayError> {
    match write_fs_file(fs, tree, path, bytes, tick) {
        Ok(_) => Ok(()),
        Err(FsError::QuotaExceeded) => Err(ReplayError::BranchQuotaExceeded {
            reclaimed_branch: false,
        }),
        Err(err) => Err(ReplayError::Fs(err)),
    }
}

fn validate_adapter_output(
    spec: &ReplayAdapterSpec,
    out: &AdapterOutput,
) -> Result<(), ReplayError> {
    if out.steps_used > spec.max_steps {
        return Err(ReplayError::AdapterStepBudgetExceeded {
            adapter_id: spec.adapter_id.clone(),
            steps_used: out.steps_used,
            max_steps: spec.max_steps,
        });
    }
    for path in out.files.keys() {
        if !spec.expected_outputs.iter().any(|exp| exp == path) {
            return Err(ReplayError::UndeclaredOutput {
                adapter_id: spec.adapter_id.clone(),
                output_path: path.clone(),
            });
        }
    }
    for expected in &spec.expected_outputs {
        if !out.files.contains_key(expected) {
            return Err(ReplayError::AdapterExecutionFailed(format!(
                "adapter {} did not produce expected output {}",
                spec.adapter_id, expected
            )));
        }
    }
    Ok(())
}

fn verify_deterministic_outputs(
    spec: &ReplayAdapterSpec,
    run0: &AdapterOutput,
    run1: &AdapterOutput,
) -> Result<(), ReplayError> {
    for expected in &spec.expected_outputs {
        let bytes0 = run0.files.get(expected);
        let bytes1 = run1.files.get(expected);
        if bytes0 != bytes1 || bytes0.map(|b| sha256(b)) != bytes1.map(|b| sha256(b)) {
            return Err(ReplayError::NondeterministicOutput {
                adapter_id: spec.adapter_id.clone(),
                output_path: expected.clone(),
            });
        }
    }
    Ok(())
}

fn build_structured_diff(
    live: &BTreeMap<String, Vec<u8>>,
    candidate: &BTreeMap<String, Vec<u8>>,
) -> Vec<WhatIfDiffEntry> {
    let mut keys: Vec<&String> = live.keys().chain(candidate.keys()).collect();
    keys.sort();
    keys.dedup();

    let mut entries = Vec::with_capacity(keys.len());
    for rel in keys {
        match (live.get(rel), candidate.get(rel)) {
            (None, Some(c)) => entries.push(WhatIfDiffEntry {
                rel_path: rel.clone(),
                kind: WhatIfDiffKind::Added,
                live_digest: None,
                candidate_digest: Some(sha256(c)),
            }),
            (Some(l), None) => entries.push(WhatIfDiffEntry {
                rel_path: rel.clone(),
                kind: WhatIfDiffKind::Removed,
                live_digest: Some(sha256(l)),
                candidate_digest: None,
            }),
            (Some(l), Some(c)) => {
                let l_dig = sha256(l);
                let c_dig = sha256(c);
                let kind = if l == c && l_dig == c_dig {
                    WhatIfDiffKind::Preserved
                } else {
                    WhatIfDiffKind::Modified
                };
                entries.push(WhatIfDiffEntry {
                    rel_path: rel.clone(),
                    kind,
                    live_digest: Some(l_dig),
                    candidate_digest: Some(c_dig),
                });
            }
            (None, None) => {}
        }
    }
    entries
}

fn compute_whatif_manifest_digest(manifest: &WhatIfManifest) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(buf, "schema={}", manifest.schema_version);
    let _ = writeln!(buf, "plan_id={}", manifest.plan_id);
    let _ = writeln!(
        buf,
        "plan_digest={}",
        hex_encode_digest(&manifest.plan_digest)
    );
    let _ = writeln!(buf, "branch_id={}", manifest.branch_id);
    let _ = writeln!(buf, "scope={}", manifest.scope);
    let _ = writeln!(
        buf,
        "live_tree={}",
        hex_encode_digest(&manifest.live_tree_digest)
    );
    let _ = writeln!(
        buf,
        "candidate_tree={}",
        hex_encode_digest(&manifest.candidate_tree_digest)
    );
    for (rel, dig) in &manifest.candidate_file_digests {
        let _ = writeln!(buf, "file={rel}:{}", hex_encode_digest(dig));
    }
    sha256(buf.as_bytes())
}

fn annotate_reclaimed(err: ReplayError, reclaimed: bool) -> ReplayError {
    match err {
        ReplayError::Cancelled { step, .. } => ReplayError::Cancelled {
            step,
            reclaimed_branch: reclaimed,
        },
        ReplayError::TimedOut { elapsed_ticks, .. } => ReplayError::TimedOut {
            elapsed_ticks,
            reclaimed_branch: reclaimed,
        },
        ReplayError::BranchQuotaExceeded { .. } => ReplayError::BranchQuotaExceeded {
            reclaimed_branch: reclaimed,
        },
        other => other,
    }
}
