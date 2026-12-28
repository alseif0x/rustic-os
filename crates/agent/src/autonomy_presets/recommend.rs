// SPDX-License-Identifier: Apache-2.0
//! Scoped autonomy recommendations with explicit sample size and uncertainty notes.
//!
//! Strictly enforces `#311` non-auto-expansion invariants:
//! - Every recommendation sets `requires_explicit_human_acceptance = true` and
//!   `auto_expanded = false`.
//! - Sensitive effects (`ExternalSend`, `OriginalDelete`) and `/vault` can never be
//!   recommended for unattended auto-execution.
//! - Declined recommendations are remembered deterministically and cause zero privilege change.

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use rustic_rbus::ActionMask;

use crate::policy::PolicyScope;
use crate::session::AgentKind;

use super::{AutonomyRule, EffectKind, PresetError, RuleConfirmation, TargetKind, validate_rule};

const MIN_RECOMMENDATION_SAMPLES: usize = 5;
const MIN_RECENT_RECOMMENDATION_SAMPLES: usize = 3;

/// Observed verified outcome or reviewed error used to compute scoped recommendations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutcomeSample {
    pub sample_id: u64,
    pub actor: String,
    pub actor_kind: AgentKind,
    pub resource_scope: PolicyScope,
    pub target_kind: TargetKind,
    pub actions: ActionMask,
    pub effect_kind: EffectKind,
    pub verified_success: bool,
    pub reviewed_error: bool,
    pub observed_tick: u64,
}

/// Persisted record of an explicitly declined recommendation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclinedRecommendation {
    pub recommendation_id: String,
    pub declined_tick: u64,
    pub reason: String,
}

/// Scoped autonomy suggestion that NEVER auto-expands privileges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomyRecommendation {
    pub recommendation_id: String,
    pub proposed_rule: AutonomyRule,
    pub sample_size: usize,
    pub verified_successes: usize,
    pub reviewed_errors: usize,
    pub recent_samples: usize,
    pub recency_window_ticks: u64,
    pub favorable: bool,
    pub uncertainty_note: String,
    pub requires_explicit_human_acceptance: bool,
    pub auto_expanded: bool,
    pub previously_declined: bool,
}

/// Inputs for [`generate_recommendation`].
pub struct RecommendationRequest<'a> {
    pub rule_id: &'a str,
    pub actor: Option<&'a str>,
    pub actor_kind: AgentKind,
    pub resource_scope: PolicyScope,
    pub target_kind: TargetKind,
    pub actions: ActionMask,
    pub effect_kind: EffectKind,
    pub max_ttl_ms: u64,
    pub now_tick: u64,
    pub recency_window_ticks: u64,
}

fn compute_recommendation_id(req: &RecommendationRequest<'_>) -> String {
    let canonical = format!(
        "rustic-rec-v1|{}|{}|{}|{}|{}|{}",
        req.actor.unwrap_or("*"),
        req.actor_kind.as_str(),
        req.resource_scope.as_display(),
        req.target_kind.as_str(),
        req.actions.bits(),
        req.effect_kind.as_str()
    );
    let digest = rustic_crypto::sha256(canonical.as_bytes());
    let mut id = String::from("rec-");
    for byte in &digest[..6] {
        let _ = write!(id, "{byte:02x}");
    }
    id
}

/// Computes a strictly scoped recommendation from verified outcome samples, reviewed errors,
/// recency, and sample size. Always sets `requires_explicit_human_acceptance = true` and
/// `auto_expanded = false`, and refuses to suggest auto-execution for sensitive effects.
pub fn generate_recommendation(
    samples: &[OutcomeSample],
    req: &RecommendationRequest<'_>,
    declined: &[DeclinedRecommendation],
) -> Result<AutonomyRecommendation, PresetError> {
    let proposed_rule = AutonomyRule {
        rule_id: String::from(req.rule_id),
        actor: req.actor.map(String::from),
        actor_kind: Some(req.actor_kind),
        resource_scope: req.resource_scope.clone(),
        target_kind: req.target_kind,
        actions: req.actions,
        destination: None,
        effect_kind: req.effect_kind,
        max_ttl_ms: req.max_ttl_ms,
        confirmation: RuleConfirmation::None,
    };
    // Rejects coarse tiers, /vault, unbounded TTL, ExternalSend/OriginalDelete auto-expansion.
    validate_rule(&proposed_rule)?;

    let recommendation_id = compute_recommendation_id(req);
    let previously_declined = declined
        .iter()
        .any(|d| d.recommendation_id == recommendation_id);

    let mut sample_size = 0usize;
    let mut verified_successes = 0usize;
    let mut reviewed_errors = 0usize;
    let mut recent_samples = 0usize;

    for sample in samples {
        let actor_ok = req.actor.is_none_or(|a| sample.actor == a);
        if !actor_ok
            || sample.actor_kind != req.actor_kind
            || sample.resource_scope != req.resource_scope
            || sample.target_kind != req.target_kind
            || sample.effect_kind != req.effect_kind
            || !sample.actions.contains(req.actions)
        {
            continue;
        }
        sample_size += 1;
        if sample.reviewed_error {
            reviewed_errors += 1;
        } else if sample.verified_success {
            verified_successes += 1;
        }
        if req.now_tick.saturating_sub(sample.observed_tick) <= req.recency_window_ticks {
            recent_samples += 1;
        }
    }

    let favorable = !previously_declined
        && sample_size >= MIN_RECOMMENDATION_SAMPLES
        && reviewed_errors == 0
        && verified_successes == sample_size
        && recent_samples >= MIN_RECENT_RECOMMENDATION_SAMPLES;

    let uncertainty_note = if previously_declined {
        format!(
            "previously declined by owner (N={sample_size}, verified={verified_successes}); \
             no automatic re-suggestion or privilege expansion permitted"
        )
    } else if sample_size == 0 {
        String::from("high uncertainty: zero matching verified samples; do not relax confirmation")
    } else if reviewed_errors > 0 {
        format!(
            "high uncertainty: {reviewed_errors} reviewed error(s) in {sample_size} sample(s); \
             keep exact confirmation"
        )
    } else if sample_size < MIN_RECOMMENDATION_SAMPLES {
        format!(
            "insufficient sample size (N={sample_size} < {MIN_RECOMMENDATION_SAMPLES}); \
             uncertainty remains high"
        )
    } else if recent_samples < MIN_RECENT_RECOMMENDATION_SAMPLES {
        format!(
            "stale evidence: only {recent_samples} recent sample(s) within window; \
             behavior may have drifted"
        )
    } else {
        format!(
            "bounded evidence (N={sample_size}, verified={verified_successes}, \
             recent={recent_samples}, reviewed_errors=0): past outcomes do not guarantee \
             future safety under novel inputs or provider/tool changes; explicit human \
             acceptance is required"
        )
    };

    Ok(AutonomyRecommendation {
        recommendation_id,
        proposed_rule,
        sample_size,
        verified_successes,
        reviewed_errors,
        recent_samples,
        recency_window_ticks: req.recency_window_ticks,
        favorable,
        uncertainty_note,
        requires_explicit_human_acceptance: true,
        auto_expanded: false,
        previously_declined,
    })
}
