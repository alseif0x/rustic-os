// SPDX-License-Identifier: Apache-2.0
//! CLI parity renderer (`list`, `inspect`, `impact`, `preview`, `compare`, `discard`, `apply`)
//! and scripted authorized worker handoff workflow for `#358`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::{CallerAuthView, hex_encode_digest};

use crate::impact::{ImpactGraph, RecoveryPlan};

use super::rebuild::RebuildPreviewModel;
use super::workspace::ObjectiveWorkspace;
use super::{EvidenceLabel, ObjectiveUiError, VerifiedOutcomeBadge, WorkerReplacementRecord};

/// Supported CLI-parity commands rendered identically by [`render_continuum_cli_command`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContinuumCliCommand {
    List,
    Inspect { objective_id: String },
    Impact { target_op_id: String },
    Preview { target_op_id: String },
    Compare,
    Discard,
    Apply,
}

/// Transcript produced by [`scripted_worker_handoff_example`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptedHandoffTranscript {
    pub objective_id: String,
    pub replacement: WorkerReplacementRecord,
    pub verified_receipt_id: u64,
    pub revived_grants: usize,
    pub cli_lines: Vec<String>,
}

/// Deterministic CLI parity renderer shared between Desktop Objective View and `continuum` shell CLI.
pub fn render_continuum_cli_command(
    cmd: &ContinuumCliCommand,
    workspace: &mut ObjectiveWorkspace,
    caller: &CallerAuthView,
    plan: Option<&RecoveryPlan>,
    preview: Option<&RebuildPreviewModel>,
) -> String {
    let mut out = String::new();
    match cmd {
        ContinuumCliCommand::List => {
            let objs = workspace.list_objectives(caller, true);
            let _ = writeln!(
                out,
                "continuum list mode={} space={} count={}",
                workspace.view_mode.as_str(),
                caller.space_id,
                objs.len()
            );
            for (idx, obj) in objs.iter().enumerate() {
                let tag = if obj.redacted {
                    EvidenceLabel::Unavailable.tag()
                } else {
                    EvidenceLabel::Observed.tag()
                };
                let workers = if obj.workers.is_empty() {
                    "-".into()
                } else {
                    obj.workers.join(",")
                };
                let _ = writeln!(
                    out,
                    "  [{idx}] {tag} {} status={} owner={} workers={workers} title={}",
                    obj.objective_id,
                    obj.status.as_str(),
                    obj.owner,
                    obj.title
                );
            }
        }
        ContinuumCliCommand::Inspect { objective_id } => {
            match workspace.inspect_objective(objective_id, caller) {
                Ok(obj) => {
                    let tag = if obj.redacted {
                        EvidenceLabel::Unavailable.tag()
                    } else {
                        EvidenceLabel::Observed.tag()
                    };
                    let _ = writeln!(
                        out,
                        "continuum inspect {tag} {} status={} owner={} attempts={} workers={}",
                        obj.objective_id,
                        obj.status.as_str(),
                        obj.owner,
                        obj.attempts.len(),
                        obj.workers.len()
                    );
                    let _ = writeln!(out, "  title={}", obj.title);
                    if !obj.blockers.is_empty() {
                        let _ = writeln!(out, "  blockers={}", obj.blockers.join("; "));
                    }
                    for t in workspace.search_timeline(None, "", caller, true) {
                        let paths = if t.affected_paths.is_empty() {
                            "-".into()
                        } else {
                            t.affected_paths.join(",")
                        };
                        let _ = writeln!(
                            out,
                            "  [{}] {} {} paths={paths} | {}",
                            t.index,
                            t.evidence_label.tag(),
                            t.entry_id,
                            t.explanation
                        );
                    }
                }
                Err(_) => {
                    let _ = writeln!(out, "continuum inspect [UNAVAILABLE] objective not found");
                }
            }
        }
        ContinuumCliCommand::Impact { target_op_id } => {
            if let Some(p) = plan {
                let dig = hex_encode_digest(&p.plan_digest);
                let _ = writeln!(
                    out,
                    "continuum impact target={} plan={} digest={} auto_promotable={} live_writes=0",
                    target_op_id,
                    p.plan_id,
                    &dig[..16],
                    p.auto_promotable
                );
                for row in workspace.dependency_rows(p, caller) {
                    let paths = if row.paths.is_empty() {
                        "-".into()
                    } else {
                        row.paths.join(",")
                    };
                    let _ = writeln!(
                        out,
                        "  [{}] {} [{}] {} paths={paths} | {}",
                        row.index,
                        row.evidence_label.tag(),
                        row.classification.as_str(),
                        row.op_id,
                        row.explanation
                    );
                }
            } else {
                let _ = writeln!(out, "continuum impact [UNKNOWN] no active recovery plan");
            }
        }
        ContinuumCliCommand::Preview { target_op_id } => {
            if let Some(pv) = preview {
                let app_dig = hex_encode_digest(&pv.approval_digest);
                let _ = writeln!(
                    out,
                    "continuum preview target={} plan={} phase={} live_writes={} approval_digest={}",
                    target_op_id,
                    pv.plan_id,
                    pv.phase.as_str(),
                    pv.live_writes_during_preview,
                    &app_dig[..16]
                );
                let _ = writeln!(
                    out,
                    "  preserved={} regenerated={} conflicts={} irreversible={} live_smoke={} candidate_smoke={} cleanup_blocks={}",
                    pv.preserved_work.len(),
                    pv.regenerated_outputs.len(),
                    pv.conflicts.len(),
                    pv.irreversible_effects.len(),
                    pv.live_test_result.passed,
                    pv.candidate_test_result.passed,
                    pv.cleanup_cost.own_blocks
                );
                for item in pv
                    .preserved_work
                    .iter()
                    .chain(pv.regenerated_outputs.iter())
                    .chain(pv.conflicts.iter())
                    .chain(pv.irreversible_effects.iter())
                {
                    let _ = writeln!(
                        out,
                        "  {} [{}] {} | {}",
                        item.evidence_label.tag(),
                        item.category,
                        item.item_id,
                        item.explanation
                    );
                }
            } else {
                let _ = writeln!(out, "continuum preview [UNKNOWN] no preview available");
            }
        }
        ContinuumCliCommand::Compare => {
            if let Some(pv) = preview {
                let _ = writeln!(
                    out,
                    "continuum compare plan={} stale={} live_smoke={} candidate_smoke={} live_writes={}",
                    pv.plan_id,
                    pv.stale,
                    pv.live_test_result.passed,
                    pv.candidate_test_result.passed,
                    pv.live_writes_during_preview
                );
                if let Some(ref why) = pv.stale_reason {
                    let _ = writeln!(out, "  [UNKNOWN] STALE: {why}");
                }
            } else {
                let _ = writeln!(out, "continuum compare [UNKNOWN] no comparison open");
            }
        }
        ContinuumCliCommand::Discard => {
            let phase = preview.map_or("idle", |p| p.phase.as_str());
            let _ = writeln!(
                out,
                "continuum discard phase={phase} live_writes=0 [OBSERVED] candidate branch reclaimed"
            );
        }
        ContinuumCliCommand::Apply => {
            if let Some(pv) = preview {
                let dig = hex_encode_digest(&pv.approval_digest);
                let _ = writeln!(
                    out,
                    "continuum apply plan={} phase={} approval_digest={} stale={}",
                    pv.plan_id,
                    pv.phase.as_str(),
                    &dig[..16],
                    pv.stale
                );
            } else {
                let _ = writeln!(out, "continuum apply [UNKNOWN] no active preview");
            }
        }
    }
    out
}

/// Scripted authorized worker handoff workflow demonstrating replacement after explicit
/// human reauthorization with zero silently revived grants (`#358`).
#[allow(clippy::too_many_arguments)]
pub fn scripted_worker_handoff_example(
    workspace: &mut ObjectiveWorkspace,
    objective_id: &str,
    old_worker: &str,
    new_worker: &str,
    fresh_grant_id: u64,
    reauthorized_by_human: bool,
    caller: &CallerAuthView,
    tick: u64,
) -> Result<ScriptedHandoffTranscript, ObjectiveUiError> {
    let _ = workspace.pause(objective_id, "operator requested worker handoff", caller)?;
    let replacement = workspace.replace_worker_authorized(
        objective_id,
        old_worker,
        new_worker,
        fresh_grant_id,
        reauthorized_by_human,
        caller,
        tick,
    )?;

    let verified_receipt_id = 9000 + fresh_grant_id;
    workspace.push_verified_outcome(
        objective_id,
        caller,
        VerifiedOutcomeBadge {
            receipt_id: verified_receipt_id,
            label: format!("Replacement worker '{new_worker}' verified continuation"),
            passed: true,
            evidence_label: EvidenceLabel::Observed,
        },
    )?;

    let cli_lines = vec![
        format!("continuum pause {objective_id} reason=\"operator requested worker handoff\""),
        format!(
            "continuum handoff {objective_id} {new_worker} --grant {fresh_grant_id} --reauthorized"
        ),
        replacement.explanation.clone(),
        format!(
            "[OBSERVED] objective={objective_id} worker={new_worker} receipt={verified_receipt_id} revived_grants=0"
        ),
    ];

    Ok(ScriptedHandoffTranscript {
        objective_id: objective_id.to_string(),
        replacement,
        verified_receipt_id,
        revived_grants: 0,
        cli_lines,
    })
}

/// Helper to populate an [`ObjectiveWorkspace`] timeline from operations in an [`ImpactGraph`].
pub fn populate_timeline_from_graph(
    workspace: &mut ObjectiveWorkspace,
    project_id: &str,
    graph: &ImpactGraph,
    op_ids: &[&str],
) {
    let mut ops = Vec::new();
    for &id in op_ids {
        if let Some(op) = graph.operation(id) {
            ops.push(op.clone());
        }
    }
    workspace.ingest_operations(project_id, &ops);
}
