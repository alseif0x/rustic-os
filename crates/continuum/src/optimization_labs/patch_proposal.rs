// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Local Patch & Draft PR Assembler (`#304`).
//!
//! Assembles deterministic local unified patches and draft PR descriptions from accepted
//! [`SelfImprovementLab`] attempts, verifies reproducibility from a clean checkout, and
//! enforces non-negotiable human-authorization invariants (`auto_pushed == false`,
//! `auto_pr_submitted == false`, `live_replacement_performed == false`,
//! `privilege_expanded == false`, `requires_separate_human_auth == true`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::self_lab::{EnvironmentProfile, LabAttemptInput, SelfImprovementLab};
use super::{
    OptimizationLabError, PatchHunk, SELF_LAB_SCHEMA, is_forbidden_control_or_secret_path,
    is_valid_identifier, normalize_repo_path, sha256_hex,
};

/// Human-gated post-lab actions that ALWAYS require separate human authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HumanGatedAction {
    Publish,
    Merge,
    Release,
    Install,
}

impl HumanGatedAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Publish => "publish",
            Self::Merge => "merge",
            Self::Release => "release",
            Self::Install => "install",
        }
    }
}

/// Structured draft PR description covering method, metrics, trade-offs, licensing, and rollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftPrDescription {
    pub title: String,
    pub method: String,
    pub before_metric_us: u64,
    pub after_metric_us: u64,
    pub improvement_pct: u32,
    pub before_memory_kib: u64,
    pub after_memory_kib: u64,
    pub trade_offs: Vec<String>,
    pub licensing_notes: String,
    pub rollback_instructions: Vec<String>,
    pub rendered_markdown: String,
}

/// Clean-checkout reproducibility verification result for a [`DraftPatchProposal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanCheckoutRepro {
    pub proposal_id: String,
    pub pinned_rev: String,
    pub hardware_profile: String,
    pub build_profile: String,
    pub patch_digest: String,
    pub clean_checkout_digest: String,
    pub reproduced_metric_us: u64,
    pub matches_lab_result: bool,
    pub commands: Vec<String>,
}

/// Local patch and draft PR bundle assembled from an accepted [`SelfImprovementLab`] attempt.
///
/// Hard safety invariants guaranteed on every constructed proposal:
/// - `auto_pushed == false`
/// - `auto_pr_submitted == false`
/// - `live_replacement_performed == false`
/// - `privilege_expanded == false`
/// - `requires_separate_human_auth == true`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftPatchProposal {
    pub schema: String,
    pub proposal_id: String,
    pub lab_id: String,
    pub attempt_id: String,
    pub pinned_rev: String,
    pub hardware_profile: String,
    pub build_profile: String,
    pub unified_patch: String,
    pub patch_digest: String,
    pub pr_description: DraftPrDescription,
    pub failed_attempts_count: usize,
    pub auto_pushed: bool,
    pub auto_pr_submitted: bool,
    pub live_replacement_performed: bool,
    pub privilege_expanded: bool,
    pub requires_separate_human_auth: bool,
    pub publication_auth_required: bool,
    pub merge_auth_required: bool,
    pub release_auth_required: bool,
    pub install_auth_required: bool,
}

impl DraftPatchProposal {
    /// Verifies that all non-negotiable local-only and human-gated safety invariants hold.
    pub fn verify_safety_invariants(&self) -> Result<(), OptimizationLabError> {
        if self.auto_pushed {
            return Err(OptimizationLabError::SafetyInvariantViolated(
                "auto_pushed_must_be_false",
            ));
        }
        if self.auto_pr_submitted {
            return Err(OptimizationLabError::SafetyInvariantViolated(
                "auto_pr_submitted_must_be_false",
            ));
        }
        if self.live_replacement_performed {
            return Err(OptimizationLabError::SafetyInvariantViolated(
                "live_replacement_must_be_false",
            ));
        }
        if self.privilege_expanded {
            return Err(OptimizationLabError::SafetyInvariantViolated(
                "privilege_expansion_must_be_false",
            ));
        }
        if !self.requires_separate_human_auth
            || !self.publication_auth_required
            || !self.merge_auth_required
            || !self.release_auth_required
            || !self.install_auth_required
        {
            return Err(OptimizationLabError::SafetyInvariantViolated(
                "separate_human_auth_must_be_true",
            ));
        }
        if sha256_hex(self.unified_patch.as_bytes()) != self.patch_digest {
            return Err(OptimizationLabError::PatchDigestMismatch);
        }
        Ok(())
    }
}

/// Renders a deterministic local unified diff from validated [`PatchHunk`]s.
pub fn render_unified_patch(hunks: &[PatchHunk]) -> String {
    let mut out = String::new();
    for h in hunks {
        out.push_str(&format!("--- a/{}\n+++ b/{}\n", h.path, h.path));
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            h.start_line,
            h.old_lines.len(),
            h.start_line,
            h.new_lines.len()
        ));
        for old in &h.old_lines {
            out.push('-');
            out.push_str(old);
            out.push('\n');
        }
        for new in &h.new_lines {
            out.push('+');
            out.push_str(new);
            out.push('\n');
        }
    }
    out
}

/// Assembles a local unified patch and draft PR description from an accepted lab attempt.
pub fn assemble_draft_proposal(
    lab: &SelfImprovementLab,
    accepted_input: &LabAttemptInput,
    proposal_id: &str,
    title: &str,
    trade_offs: Vec<String>,
    licensing_notes: &str,
    rollback_instructions: Vec<String>,
) -> Result<DraftPatchProposal, OptimizationLabError> {
    if !is_valid_identifier(proposal_id) {
        return Err(OptimizationLabError::InvalidIdentifier);
    }
    let attempt_rec = lab
        .attempts()
        .iter()
        .find(|a| a.attempt_id == accepted_input.attempt_id && a.accepted)
        .ok_or_else(|| {
            OptimizationLabError::AttemptNotAccepted(accepted_input.attempt_id.clone())
        })?;
    if title.trim().is_empty() {
        return Err(OptimizationLabError::IncompleteProposalMetadata("title"));
    }
    if trade_offs.is_empty() || trade_offs.iter().all(|t| t.trim().is_empty()) {
        return Err(OptimizationLabError::IncompleteProposalMetadata(
            "trade_offs",
        ));
    }
    if licensing_notes.trim().is_empty() {
        return Err(OptimizationLabError::IncompleteProposalMetadata(
            "licensing_notes",
        ));
    }
    if rollback_instructions.is_empty() || rollback_instructions.iter().all(|r| r.trim().is_empty())
    {
        return Err(OptimizationLabError::IncompleteProposalMetadata(
            "rollback_instructions",
        ));
    }
    if accepted_input.hunks.is_empty() {
        return Err(OptimizationLabError::IncompleteProposalMetadata("hunks"));
    }

    for hunk in &accepted_input.hunks {
        let p = normalize_repo_path(&hunk.path).ok_or(OptimizationLabError::InvalidPath)?;
        if is_forbidden_control_or_secret_path(&p)
            || !lab.config().approved_source_paths.contains(&p)
        {
            return Err(OptimizationLabError::ForbiddenPathInAllowlist(p));
        }
    }

    let unified_patch = render_unified_patch(&accepted_input.hunks);
    let patch_digest = sha256_hex(unified_patch.as_bytes());
    let before_us = attempt_rec.before_metric_us;
    let after_us = attempt_rec.after_metric_us;
    let improvement_pct = if before_us == 0 {
        0
    } else {
        u32::try_from(
            (u128::from(before_us.saturating_sub(after_us)).saturating_mul(100))
                / u128::from(before_us),
        )
        .unwrap_or(0)
    };
    let failed_attempts_count = lab.attempts().iter().filter(|a| !a.accepted).count();

    let mut md = format!(
        "# {title}\n\n\
         - **Schema:** `{SELF_LAB_SCHEMA}`\n\
         - **Pinned Revision:** `{}`\n\
         - **Environment:** `{}` / `{}`\n\
         - **Method:** {}\n\
         - **Metrics (Before -> After):** `{before_us} us -> {after_us} us` (`-{improvement_pct}%`), \
           memory `{} KiB -> {} KiB`\n\
         - **Retained Failed Attempts:** `{failed_attempts_count}`\n\
         - **Patch SHA-256:** `{patch_digest}`\n\
         - **Licensing:** {}\n\n\
         ## Trade-offs\n",
        lab.config().pinned_rev,
        lab.config().env.hardware_profile,
        lab.config().env.build_profile,
        accepted_input.method_summary.trim(),
        attempt_rec.before_memory_kib,
        attempt_rec.after_memory_kib,
        licensing_notes.trim()
    );
    for item in &trade_offs {
        md.push_str(&format!("- {}\n", item.trim()));
    }
    md.push_str("\n## Rollback Instructions\n");
    for step in &rollback_instructions {
        md.push_str(&format!("- {}\n", step.trim()));
    }
    md.push_str(
        "\n## Human Authorization Required\n\
         - Local draft only: `auto_pushed=false`, `auto_pr_submitted=false`, \
           `live_replacement_performed=false`, `privilege_expanded=false`.\n\
         - Separate human authorization is required for publication, merge, release, or installation.\n",
    );

    let pr_description = DraftPrDescription {
        title: String::from(title.trim()),
        method: accepted_input.method_summary.clone(),
        before_metric_us: before_us,
        after_metric_us: after_us,
        improvement_pct,
        before_memory_kib: attempt_rec.before_memory_kib,
        after_memory_kib: attempt_rec.after_memory_kib,
        trade_offs,
        licensing_notes: String::from(licensing_notes.trim()),
        rollback_instructions,
        rendered_markdown: md,
    };

    let proposal = DraftPatchProposal {
        schema: String::from(SELF_LAB_SCHEMA),
        proposal_id: String::from(proposal_id.trim()),
        lab_id: lab.config().lab_id.clone(),
        attempt_id: accepted_input.attempt_id.clone(),
        pinned_rev: lab.config().pinned_rev.clone(),
        hardware_profile: lab.config().env.hardware_profile.clone(),
        build_profile: lab.config().env.build_profile.clone(),
        unified_patch,
        patch_digest,
        pr_description,
        failed_attempts_count,
        auto_pushed: false,
        auto_pr_submitted: false,
        live_replacement_performed: false,
        privilege_expanded: false,
        requires_separate_human_auth: true,
        publication_auth_required: true,
        merge_auth_required: true,
        release_auth_required: true,
        install_auth_required: true,
    };
    proposal.verify_safety_invariants()?;
    Ok(proposal)
}

/// Reproduces a [`DraftPatchProposal`] from a clean checkout pinned at `clean_rev`.
pub fn reproduce_from_clean_checkout(
    proposal: &DraftPatchProposal,
    clean_rev: &str,
    env: &EnvironmentProfile,
    clean_measured_metric_us: u64,
    tolerance_pct: u32,
) -> Result<CleanCheckoutRepro, OptimizationLabError> {
    proposal.verify_safety_invariants()?;
    if clean_rev.trim() != proposal.pinned_rev {
        return Err(OptimizationLabError::BaselineMismatch {
            expected: proposal.pinned_rev.clone(),
            found: String::from(clean_rev.trim()),
        });
    }
    if env.hardware_profile != proposal.hardware_profile
        || env.build_profile != proposal.build_profile
    {
        return Err(OptimizationLabError::BaselineChecksFailed(
            "clean_checkout_env_mismatch",
        ));
    }

    let expected_after = proposal.pr_description.after_metric_us;
    let delta = clean_measured_metric_us.abs_diff(expected_after);
    let max_delta = u64::try_from(
        (u128::from(expected_after.max(1)).saturating_mul(u128::from(tolerance_pct))) / 100,
    )
    .unwrap_or(u64::MAX);
    let matches_lab_result =
        clean_measured_metric_us < proposal.pr_description.before_metric_us && delta <= max_delta;

    let seed = format!(
        "{SELF_LAB_SCHEMA}|repro|{}|{}|{}|{}|{}|{clean_measured_metric_us}|{matches_lab_result}",
        proposal.proposal_id,
        proposal.pinned_rev,
        proposal.patch_digest,
        env.hardware_profile,
        env.build_profile
    );
    let clean_checkout_digest = sha256_hex(seed.as_bytes());
    let commands = vec![
        format!("git checkout --detach {}", proposal.pinned_rev),
        format!("git apply --check {}.patch", proposal.proposal_id),
        format!("git apply {}.patch", proposal.proposal_id),
        String::from("cargo test -p rustic-continuum --test parallel_and_self_lab --locked"),
    ];

    Ok(CleanCheckoutRepro {
        proposal_id: proposal.proposal_id.clone(),
        pinned_rev: proposal.pinned_rev.clone(),
        hardware_profile: env.hardware_profile.clone(),
        build_profile: env.build_profile.clone(),
        patch_digest: proposal.patch_digest.clone(),
        clean_checkout_digest,
        reproduced_metric_us: clean_measured_metric_us,
        matches_lab_result,
        commands,
    })
}

/// Fail-closed gate enforcing separate human authorization for publish, merge, release, or install.
pub fn enforce_human_auth_gate(
    proposal: &DraftPatchProposal,
    action: HumanGatedAction,
    separate_human_authorized: bool,
) -> Result<(), OptimizationLabError> {
    proposal.verify_safety_invariants()?;
    if !separate_human_authorized {
        return Err(OptimizationLabError::SeparateHumanAuthRequired(
            action.as_str(),
        ));
    }
    Ok(())
}
