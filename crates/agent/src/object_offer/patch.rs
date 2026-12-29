// SPDX-License-Identifier: Apache-2.0
//! Anchored Patch preview, inbound DLP verification, clean rejection, and concurrent human-edit
//! conflict detection (`#255` + `#250` §2).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, normalize_workspace_path};

use crate::diff::{SideBySideDiff, compute_side_by_side_diff};

use super::dlp::{DlpGate, DlpScanResult};
use super::{OBJECT_OFFER_SCHEMA, ObjectOffer, OfferError, OfferGrant};

/// Single anchored line-range hunk expecting an exact original excerpt at `start_line` (1-based).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchHunk {
    pub hunk_id: String,
    /// 1-based inclusive starting line number in the target document.
    pub start_line: usize,
    /// Exact original lines expected starting at `start_line`.
    pub original_excerpt: String,
    /// Proposed replacement text for those anchored lines.
    pub replacement: String,
}

/// Versioned anchored patch returned by a local agent or worker against a specific [`ObjectOffer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchoredPatch {
    pub schema_version: String,
    pub patch_id: String,
    pub offer_id: u64,
    pub target_path: String,
    pub expected_revision: String,
    pub worker_actor: String,
    pub rationale: String,
    pub hunks: Vec<PatchHunk>,
}

/// Concrete conflict preventing silent overwrite of concurrent human edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchConflict {
    pub hunk_id: String,
    pub start_line: usize,
    pub reason: String,
}

/// Explicit human decision when applying a previewed [`AnchoredPatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PatchDecision {
    Approve,
    Reject,
}

/// Diff & safety preview computed prior to applying an [`AnchoredPatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchPreview {
    pub patch_id: String,
    pub offer_id: u64,
    pub target_path: String,
    pub expected_revision: String,
    pub current_revision: String,
    pub dlp_scan: DlpScanResult,
    pub diff: SideBySideDiff,
    pub conflicts: Vec<PatchConflict>,
    pub can_apply: bool,
    pub proposed_document: Option<String>,
}

/// Outcome of [`apply_anchored_patch`] guaranteeing zero silent overwrite on rejection,
/// conflict, DLP violation, or post-preview revocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatchApplyOutcome {
    Applied {
        new_document: String,
        new_revision: String,
        diff: SideBySideDiff,
    },
    RejectedByUser {
        preserved_document: String,
        preserved_revision: String,
    },
    ConflictPreservedHumanEdits {
        preserved_document: String,
        preserved_revision: String,
        conflicts: Vec<PatchConflict>,
    },
    BlockedByDlp {
        preserved_document: String,
        preserved_revision: String,
        dlp_scan: DlpScanResult,
    },
    DeniedScopeOrRevoked {
        preserved_document: String,
        preserved_revision: String,
        error: OfferError,
    },
}

/// Validates an inbound [`AnchoredPatch`], runs inbound DLP (`instructions_cannot_grant_authority`),
/// detects concurrent human-edit conflicts, and computes a side-by-side diff preview.
pub fn preview_anchored_patch(
    offer: &ObjectOffer,
    patch: &AnchoredPatch,
    current_document: &str,
    current_revision: &str,
    dlp_gate: &DlpGate,
    grant: &OfferGrant,
    now_tick: u64,
) -> Result<PatchPreview, OfferError> {
    validate_patch_scope_and_grants(offer, patch, grant, now_tick)?;

    let dlp_scan = dlp_gate.scan_inbound_patch(patch, offer);
    let (proposed_document, conflicts) =
        compute_anchored_application(patch, current_document, current_revision);
    let diff = match &proposed_document {
        Some(next) => compute_side_by_side_diff(current_document, next),
        None => compute_side_by_side_diff(current_document, current_document),
    };
    let can_apply = dlp_scan.allowed
        && !dlp_scan.blocked
        && conflicts.is_empty()
        && proposed_document.is_some();

    Ok(PatchPreview {
        patch_id: patch.patch_id.clone(),
        offer_id: patch.offer_id,
        target_path: patch.target_path.clone(),
        expected_revision: patch.expected_revision.clone(),
        current_revision: String::from(current_revision),
        dlp_scan,
        diff,
        conflicts,
        can_apply,
        proposed_document,
    })
}

/// Applies or cleanly rejects an [`AnchoredPatch`] after re-verifying live grants, offer scope,
/// inbound DLP rules, expected revision, and anchored excerpt text.
///
/// Concurrent human edits NEVER get silently overwritten.
#[allow(clippy::too_many_arguments)]
pub fn apply_anchored_patch(
    offer: &ObjectOffer,
    patch: &AnchoredPatch,
    current_document: &str,
    current_revision: &str,
    dlp_gate: &DlpGate,
    grant: &OfferGrant,
    decision: PatchDecision,
    now_tick: u64,
) -> PatchApplyOutcome {
    if decision == PatchDecision::Reject {
        return PatchApplyOutcome::RejectedByUser {
            preserved_document: String::from(current_document),
            preserved_revision: String::from(current_revision),
        };
    }

    if let Err(error) = validate_patch_scope_and_grants(offer, patch, grant, now_tick) {
        return PatchApplyOutcome::DeniedScopeOrRevoked {
            preserved_document: String::from(current_document),
            preserved_revision: String::from(current_revision),
            error,
        };
    }

    let dlp_scan = dlp_gate.scan_inbound_patch(patch, offer);
    if dlp_scan.blocked || !dlp_scan.allowed {
        return PatchApplyOutcome::BlockedByDlp {
            preserved_document: String::from(current_document),
            preserved_revision: String::from(current_revision),
            dlp_scan,
        };
    }

    let (proposed, conflicts) =
        compute_anchored_application(patch, current_document, current_revision);
    if !conflicts.is_empty() {
        return PatchApplyOutcome::ConflictPreservedHumanEdits {
            preserved_document: String::from(current_document),
            preserved_revision: String::from(current_revision),
            conflicts,
        };
    }

    let Some(new_document) = proposed else {
        return PatchApplyOutcome::ConflictPreservedHumanEdits {
            preserved_document: String::from(current_document),
            preserved_revision: String::from(current_revision),
            conflicts: alloc::vec![PatchConflict {
                hunk_id: String::from("patch"),
                start_line: 1,
                reason: String::from("anchored patch failed to produce an unambiguous target"),
            }],
        };
    };

    let diff = compute_side_by_side_diff(current_document, &new_document);
    let new_revision = format!("{current_revision}+patch:{}", patch.patch_id);
    PatchApplyOutcome::Applied {
        new_document,
        new_revision,
        diff,
    }
}

fn validate_patch_scope_and_grants(
    offer: &ObjectOffer,
    patch: &AnchoredPatch,
    grant: &OfferGrant,
    now_tick: u64,
) -> Result<(), OfferError> {
    if patch.schema_version != OBJECT_OFFER_SCHEMA {
        return Err(OfferError::InvalidSchemaVersion);
    }
    if patch.offer_id != offer.offer_id {
        return Err(OfferError::PatchOfferMismatch);
    }
    let norm_target =
        normalize_workspace_path(&patch.target_path).map_err(|_| OfferError::PatchPathMismatch)?;
    if norm_target != offer.source_path {
        return Err(OfferError::PatchPathMismatch);
    }
    if patch.hunks.is_empty() {
        return Err(OfferError::EmptyPatchHunks);
    }
    if !offer.allowed_ops.contains(ActionMask::WRITE) {
        return Err(OfferError::PatchWriteNotAllowed);
    }
    offer.verify_active_for_grant(grant, ActionMask::READ | ActionMask::WRITE, now_tick)?;
    Ok(())
}

fn compute_anchored_application(
    patch: &AnchoredPatch,
    current_document: &str,
    current_revision: &str,
) -> (Option<String>, Vec<PatchConflict>) {
    let mut conflicts = Vec::new();
    if current_revision != patch.expected_revision {
        conflicts.push(PatchConflict {
            hunk_id: String::from("revision"),
            start_line: 1,
            reason: format!(
                "concurrent human edit detected: expected revision '{}' but live revision is '{}'",
                patch.expected_revision, current_revision
            ),
        });
    }

    let trailing_newline = current_document.ends_with('\n');
    let lines: Vec<&str> = split_lines_preserving(current_document);

    let mut ordered: Vec<&PatchHunk> = patch.hunks.iter().collect();
    ordered.sort_by_key(|h| h.start_line);

    let mut planned: Vec<(usize, usize, Vec<String>)> = Vec::with_capacity(ordered.len());
    let mut prev_end = 0usize;

    for hunk in ordered {
        if hunk.start_line == 0 {
            conflicts.push(PatchConflict {
                hunk_id: hunk.hunk_id.clone(),
                start_line: 0,
                reason: String::from("hunk start_line must be >= 1"),
            });
            continue;
        }
        let start_idx = hunk.start_line - 1;
        let expected_lines = split_lines_preserving(&hunk.original_excerpt);
        let span = expected_lines.len();
        let end_idx = start_idx.saturating_add(span);

        if start_idx < prev_end {
            conflicts.push(PatchConflict {
                hunk_id: hunk.hunk_id.clone(),
                start_line: hunk.start_line,
                reason: String::from("overlapping anchored patch hunks"),
            });
            continue;
        }
        if end_idx > lines.len() {
            conflicts.push(PatchConflict {
                hunk_id: hunk.hunk_id.clone(),
                start_line: hunk.start_line,
                reason: String::from("anchored line range exceeds live document length"),
            });
            continue;
        }
        if lines[start_idx..end_idx] != expected_lines[..] {
            conflicts.push(PatchConflict {
                hunk_id: hunk.hunk_id.clone(),
                start_line: hunk.start_line,
                reason: String::from(
                    "anchor excerpt mismatch: human edited targeted lines while worker was busy",
                ),
            });
            continue;
        }
        prev_end = end_idx;
        let repl: Vec<String> = if hunk.replacement.is_empty() {
            Vec::new()
        } else {
            split_lines_preserving(&hunk.replacement)
                .into_iter()
                .map(String::from)
                .collect()
        };
        planned.push((start_idx, end_idx, repl));
    }

    if !conflicts.is_empty() {
        return (None, conflicts);
    }

    let mut result_lines: Vec<String> = Vec::with_capacity(lines.len());
    let mut cursor = 0usize;
    for (start_idx, end_idx, repl) in planned {
        for &line in &lines[cursor..start_idx] {
            result_lines.push(String::from(line));
        }
        result_lines.extend(repl);
        cursor = end_idx;
    }
    for &line in &lines[cursor..] {
        result_lines.push(String::from(line));
    }

    let mut out = result_lines.join("\n");
    if trailing_newline && !out.is_empty() {
        out.push('\n');
    }
    (Some(out), conflicts)
}

fn split_lines_preserving(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let stripped = text.strip_suffix('\n').unwrap_or(text);
    stripped
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect()
}
