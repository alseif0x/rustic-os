// SPDX-License-Identifier: Apache-2.0
//! Canonical digest computation, read-only CLI summary formatting, and accuracy/scaling
//! evaluation for [`super::RecoveryPlan`] (`#354`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;

use super::{ImpactClass, RecoveryPlan};

/// Accuracy and traversal-scaling evaluation against ground-truth labeled fixture graphs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImpactEvaluationReport {
    pub total_labeled: usize,
    pub exact_matches: usize,
    pub false_positives: Vec<String>,
    pub missed_dependencies: Vec<String>,
    pub mismatched_classes: Vec<(String, ImpactClass, ImpactClass)>,
    pub traversal_steps: usize,
    pub visited_nodes: usize,
    pub total_graph_ops: usize,
}

impl ImpactEvaluationReport {
    /// Returns `true` when zero false positives, zero missed dependencies, and all labels match.
    pub fn is_perfect(&self) -> bool {
        self.false_positives.is_empty()
            && self.missed_dependencies.is_empty()
            && self.mismatched_classes.is_empty()
            && self.exact_matches == self.total_labeled
    }
}

/// Computes a deterministic SHA-256 content digest over all security-relevant fields of `plan`.
pub fn compute_plan_digest(plan: &RecoveryPlan) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(buf, "schema={}", plan.schema_version);
    let _ = writeln!(buf, "plan_id={}", plan.plan_id);
    let _ = writeln!(buf, "space={}", plan.space_id);
    let _ = writeln!(buf, "scope={}", plan.scope);
    let _ = writeln!(
        buf,
        "flags=complete:{},truncated:{},restricted:{},auto:{}",
        plan.complete, plan.truncated, plan.has_restricted_dependency, plan.auto_promotable
    );
    for t in &plan.target_ops {
        let _ = writeln!(buf, "target={t}");
    }
    for e in &plan.entries {
        let _ = writeln!(
            buf,
            "entry={}|{}|{}|{}|opaque:{}|{}",
            e.op_id,
            e.seq,
            e.classification.as_str(),
            e.recovery_class.as_str(),
            e.opaque_restricted,
            e.evidence_ref
        );
        for p in &e.affected_paths {
            let _ = writeln!(buf, "  path={p}");
        }
        for rt in &e.restore_targets {
            let pre_rev = rt
                .preimage_key
                .map(|k| alloc::format!("{}:{}", k.object_id, k.revision))
                .unwrap_or_else(|| "none".into());
            let pre_dig = rt
                .preimage_digest
                .map(|d| hex_encode_digest(&d))
                .unwrap_or_else(|| "none".into());
            let _ = writeln!(
                buf,
                "  restore={}|obj:{}|removed:{}|pre:{}|{}",
                rt.path, rt.object_id, rt.removed_revision, pre_rev, pre_dig
            );
        }
    }
    for (path, pin) in &plan.pinned_base_revisions {
        let _ = writeln!(
            buf,
            "pin={}|obj:{}|rev:{}|{}",
            path,
            pin.object_id,
            pin.revision,
            hex_encode_digest(&pin.digest)
        );
    }
    for d in &plan.diagnostics {
        let _ = writeln!(
            buf,
            "diag={}|{}|opaque:{}",
            d.kind.as_str(),
            d.op_id,
            d.opaque_restricted
        );
    }
    sha256(buf.as_bytes())
}

/// Renders a deterministic, read-only, non-leaking human CLI summary of `plan`.
pub fn render_impact_summary(plan: &RecoveryPlan) -> String {
    let mut out = String::new();
    let digest_hex = hex_encode_digest(&plan.plan_digest);
    let short_digest = &digest_hex[..16.min(digest_hex.len())];

    let _ = writeln!(
        out,
        "Continuum Impact Summary [{}] plan={} digest={}",
        plan.schema_version, plan.plan_id, short_digest
    );
    let _ = writeln!(
        out,
        "space={} scope={} complete={} truncated={} auto_promotable={}",
        plan.space_id, plan.scope, plan.complete, plan.truncated, plan.auto_promotable
    );
    let _ = writeln!(
        out,
        "targets=[{}] counts: preserve={} remove={} recompute={} conflict={} review={} blocked={}",
        plan.target_ops.join(", "),
        plan.count_class(ImpactClass::Preserve),
        plan.count_class(ImpactClass::Remove),
        plan.count_class(ImpactClass::Recompute),
        plan.count_class(ImpactClass::ResolveConflict),
        plan.count_class(ImpactClass::Review),
        plan.count_class(ImpactClass::Blocked),
    );
    let _ = writeln!(
        out,
        "traversal: visited_nodes={} max_depth={} steps={} total_graph_ops={}",
        plan.stats.visited_nodes,
        plan.stats.max_depth_reached,
        plan.stats.steps_taken,
        plan.stats.total_graph_ops
    );
    for entry in &plan.entries {
        let paths_display = if entry.opaque_restricted || entry.affected_paths.is_empty() {
            String::from("-")
        } else {
            entry.affected_paths.join(",")
        };
        let _ = writeln!(
            out,
            "  [{:<16}] {} paths={} | {} | evidence={}",
            entry.classification.as_str(),
            entry.op_id,
            paths_display,
            entry.reason,
            entry.evidence_ref
        );
    }
    if !plan.diagnostics.is_empty() {
        let _ = writeln!(out, "diagnostics ({}):", plan.diagnostics.len());
        for diag in &plan.diagnostics {
            let _ = writeln!(
                out,
                "  - [{}] {}: {}",
                diag.kind.as_str(),
                diag.op_id,
                diag.detail
            );
        }
    }
    out
}

/// Evaluates `plan` against hand-labeled ground-truth classifications, reporting false positives,
/// missed causal dependencies, exact matches, and traversal scaling metrics.
pub fn evaluate_against_labels(
    plan: &RecoveryPlan,
    expected: &BTreeMap<String, ImpactClass>,
) -> ImpactEvaluationReport {
    let mut exact_matches = 0usize;
    let mut false_positives = Vec::new();
    let mut missed_dependencies = Vec::new();
    let mut mismatched_classes = Vec::new();

    for (op_id, &want) in expected {
        match plan.class_of(op_id) {
            Some(got) if got == want => {
                exact_matches += 1;
            }
            Some(got) => {
                if want == ImpactClass::Preserve && got != ImpactClass::Preserve {
                    false_positives.push(op_id.clone());
                } else if want != ImpactClass::Preserve && got == ImpactClass::Preserve {
                    missed_dependencies.push(op_id.clone());
                }
                mismatched_classes.push((op_id.clone(), want, got));
            }
            None => {
                if want != ImpactClass::Preserve {
                    missed_dependencies.push(op_id.clone());
                }
                mismatched_classes.push((op_id.clone(), want, ImpactClass::Preserve));
            }
        }
    }

    ImpactEvaluationReport {
        total_labeled: expected.len(),
        exact_matches,
        false_positives,
        missed_dependencies,
        mismatched_classes,
        traversal_steps: plan.stats.steps_taken,
        visited_nodes: plan.stats.visited_nodes,
        total_graph_ops: plan.stats.total_graph_ops,
    }
}
