// SPDX-License-Identifier: Apache-2.0
//! Bounded credential-free plain-language [`CompactHandoff`] builder and strict text scrubber (`#252`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::{CallerAuthView, redact_intent_text};

use super::{
    CONTEXT_ENGINE_SCHEMA_VERSION, ContextEngine, ContextEngineError, EvidenceKind,
    MAX_CONTEXT_TEXT_LEN, MAX_HANDOFF_RENDER_BYTES,
};

/// Bounded plain-language handoff package guaranteed free of secrets, grants, and revoked sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactHandoff {
    pub schema_version: String,
    pub project_id: String,
    pub original_goal: String,
    pub plan_changing_decisions: Vec<String>,
    pub last_verified_result: Option<String>,
    pub conflicts_and_uncertainty: Vec<String>,
    pub current_blockers: Vec<String>,
    pub prior_attempts: Vec<String>,
    pub next_verification_step: Option<String>,
    pub user_corrections: Vec<String>,
    pub rendered_text: String,
}

impl ContextEngine {
    /// Builds a bounded plain-language [`CompactHandoff`] strictly excluding credentials,
    /// active grants, and revoked or unauthorized sources.
    pub fn build_compact_handoff(
        &self,
        project_id: &str,
        caller: &CallerAuthView,
    ) -> Result<CompactHandoff, ContextEngineError> {
        let view = self.query_project(project_id, caller, true)?;
        let original_goal = scrub_text(&view.project.original_goal, MAX_CONTEXT_TEXT_LEN);

        let mut plan_changing_decisions = Vec::new();
        let mut user_corrections = Vec::new();
        for d in view.decisions.iter().rev() {
            if d.superseded_by.is_some() {
                continue;
            }
            let line = scrub_text(
                &format!(
                    "[rev {}] {} (by {}; rationale: {})",
                    d.revision, d.summary, d.actor, d.rationale
                ),
                200,
            );
            if d.user_corrected && user_corrections.len() < 4 {
                user_corrections.push(line.clone());
            }
            if d.plan_changing && plan_changing_decisions.len() < 6 {
                plan_changing_decisions.push(line);
            }
        }
        plan_changing_decisions.reverse();
        user_corrections.reverse();

        let last_verified_item = view
            .evidence
            .iter()
            .rev()
            .find(|e| e.kind == EvidenceKind::VerifiedResult);
        let last_verified_result = last_verified_item.map(|e| {
            let status = match e.passed {
                Some(true) => "PASS",
                Some(false) => "FAIL",
                None => "RECORDED",
            };
            let stale_tag = if e.historical_stale {
                " [HISTORICAL_STALE; RERUN_REQUESTED]"
            } else {
                ""
            };
            scrub_text(
                &format!(
                    "{status}{stale_tag} rev={} env={} proc={} verifier={} source={}: {}",
                    e.revision,
                    e.environment,
                    e.verifier_procedure.as_deref().unwrap_or("none"),
                    e.verifier_actor.as_deref().unwrap_or("unknown"),
                    e.source_ref,
                    e.claim
                ),
                240,
            )
        });

        let mut conflicts_and_uncertainty = Vec::new();
        for e in &view.evidence {
            if conflicts_and_uncertainty.len() >= 8 {
                break;
            }
            if e.disputed {
                let status = match e.passed {
                    Some(true) => "PASS",
                    Some(false) => "FAIL",
                    None => "CLAIM",
                };
                conflicts_and_uncertainty.push(scrub_text(
                    &format!(
                        "DISPUTED #{} ({}, rev={}, env={}, actor={}): {}",
                        e.evidence_id, status, e.revision, e.environment, e.actor, e.claim
                    ),
                    200,
                ));
            } else if e.historical_stale && e.rerun_requested {
                conflicts_and_uncertainty.push(scrub_text(
                    &format!(
                        "STALE_NEEDS_RERUN #{} (rev={} -> {}): {}",
                        e.evidence_id,
                        e.revision,
                        e.invalidated_by_revision.as_deref().unwrap_or("newer"),
                        e.claim
                    ),
                    200,
                ));
            } else if e.kind == EvidenceKind::Hypothesis {
                conflicts_and_uncertainty.push(scrub_text(
                    &format!(
                        "UNVERIFIED_HYPOTHESIS #{} (actor={}): {}",
                        e.evidence_id, e.actor, e.claim
                    ),
                    200,
                ));
            }
        }

        let current_blockers: Vec<String> = view
            .open_questions
            .iter()
            .filter(|q| !q.resolved && q.blocker)
            .take(6)
            .map(|q| scrub_text(&format!("Q#{}: {}", q.question_id, q.question), 180))
            .collect();

        let prior_attempts: Vec<String> = view
            .activities
            .iter()
            .rev()
            .take(6)
            .map(|a| {
                let outcome = a.attempt_outcome.as_deref().unwrap_or("recorded");
                scrub_text(&format!("{} ({}): {}", a.actor, outcome, a.summary), 180)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        let next_verification_step = view
            .next_actions
            .iter()
            .rev()
            .find(|n| !n.completed)
            .map(|n| match &n.verification_step {
                Some(v) => scrub_text(&format!("{} [verify: {v}]", n.description), 200),
                None => scrub_text(&n.description, 200),
            })
            .or_else(|| {
                last_verified_item.filter(|e| e.rerun_requested).map(|e| {
                    scrub_text(
                        &format!(
                            "Re-run {} on {} at rev {}",
                            e.verifier_procedure.as_deref().unwrap_or("verifier"),
                            e.source_ref,
                            view.project.current_revision
                        ),
                        200,
                    )
                })
            });

        let mut rendered = String::with_capacity(512);
        let _ = writeln!(
            rendered,
            "Handoff ({CONTEXT_ENGINE_SCHEMA_VERSION}) project={} rev={}",
            view.project.project_id, view.project.current_revision
        );
        let _ = writeln!(rendered, "Goal: {original_goal}");
        append_section(&mut rendered, "User Corrections:", &user_corrections);
        append_section(
            &mut rendered,
            "Plan-Changing Decisions:",
            &plan_changing_decisions,
        );
        let _ = writeln!(
            rendered,
            "Last Verified Result: {}",
            last_verified_result.as_deref().unwrap_or("none")
        );
        append_section(
            &mut rendered,
            "Conflicts & Uncertainty:",
            &conflicts_and_uncertainty,
        );
        append_section(&mut rendered, "Current Blockers:", &current_blockers);
        append_section(&mut rendered, "Prior Attempts:", &prior_attempts);
        let _ = writeln!(
            rendered,
            "Next Verification Step: {}",
            next_verification_step.as_deref().unwrap_or("none")
        );

        let rendered_text = truncate_utf8(&rendered, MAX_HANDOFF_RENDER_BYTES);

        Ok(CompactHandoff {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            project_id: view.project.project_id,
            original_goal,
            plan_changing_decisions,
            last_verified_result,
            conflicts_and_uncertainty,
            current_blockers,
            prior_attempts,
            next_verification_step,
            user_corrections,
            rendered_text,
        })
    }
}

fn append_section(dst: &mut String, heading: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(dst, "{heading}");
    for item in items {
        let _ = writeln!(dst, "- {item}");
    }
}

/// Strictly scrubs secrets (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `/vault/...`),
/// active grant markers, and protected system paths without re-emitting forbidden prefixes.
pub fn scrub_text(input: &str, max_bytes: usize) -> String {
    let step1 = redact_intent_text(input);
    let mut out = String::with_capacity(step1.len().min(max_bytes));
    let bytes = step1.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < max_bytes {
        let rest = &step1[i..];
        if let Some(len) = match_extra_protected(rest) {
            let tag = "[REDACTED_PROTECTED]";
            if out.len() + tag.len() <= max_bytes {
                out.push_str(tag);
            }
            i += len + consume_tail(&step1[i + len..]);
            continue;
        }
        let ch = rest.chars().next().expect("valid utf-8 boundary");
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > max_bytes {
            break;
        }
        out.push(safe);
        i += ch.len_utf8();
    }
    out
}

fn match_extra_protected(rest: &str) -> Option<usize> {
    for pat in [
        "/etc/shadow",
        "/etc/keyring",
        "synthetic_secret_",
        "trusted_prompt_",
        "login_auth_",
    ] {
        let n = pat.len();
        if rest.len() >= n && rest.as_bytes()[..n].eq_ignore_ascii_case(pat.as_bytes()) {
            return Some(n);
        }
    }
    None
}

fn consume_tail(rest: &str) -> usize {
    let mut n = 0usize;
    for ch in rest.chars() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | ')' | ']' | '"' | '\'') {
            break;
        }
        n += ch.len_utf8();
    }
    n
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return String::from(s);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}
