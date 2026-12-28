// SPDX-License-Identifier: Apache-2.0
//! Plain-language preview, money formatting, plan digest, and contract-vs-receipts
//! comparison rendering for [`AgentContract`] (`#309`).

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use crate::approval::hex_encode_digest;
use crate::contract::{AgentContract, CONTRACT_SCHEMA_VERSION, MAX_CONTRACT_TEXT_LEN};
use crate::receipts::{ProofReceipt, ReceiptState, SkippedStepRecord, redact_sensitive_text};
use crate::session::format_duration_ms;

/// Computes a deterministic SHA-256 plan digest over objective, target revision, and steps.
pub fn compute_plan_digest(objective: &str, target_revision: &str, steps: &[&str]) -> [u8; 32] {
    let mut canonical = String::new();
    let _ = writeln!(
        canonical,
        "{CONTRACT_SCHEMA_VERSION}\nobjective={}\ntarget_revision={}\nstep_count={}",
        clean_digest_field(objective),
        clean_digest_field(target_revision),
        steps.len()
    );
    for (idx, step) in steps.iter().enumerate() {
        let _ = writeln!(canonical, "step[{idx}]={}", clean_digest_field(step));
    }
    rustic_crypto::sha256(canonical.as_bytes())
}

/// Formats integer minor currency units deterministically (e.g. `150` -> `EUR 1.50`).
pub fn format_money_minor(currency: &str, minor: u64) -> String {
    format!("{currency} {}.{:02}", minor / 100, minor % 100)
}

/// Renders a plain-language preview from the exact structured [`AgentContract`] enforced at
/// dispatch, highlighting unresolved requirements, affected recipients, and irreversible actions.
pub fn render_contract_preview(contract: &AgentContract) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Agent Contract #{} v{} [{}] ({})\nObjective: {}\nActor: {} ({})\nRevision: {} | Plan Digest: {}\nLimits: time={} | budget={} / {}\nReadable scopes: {}\nWritable scopes: {}\nAllowed hosts: {}\nAllowed effects: {}\nExclusions: {}\nSuccess checks: {}\nRecovery limits: {}",
        contract.contract_id,
        contract.version,
        contract.status.as_str(),
        contract.schema_version,
        redact_sensitive_text(&contract.objective),
        redact_sensitive_text(&contract.actor),
        contract.actor_kind.as_str(),
        redact_sensitive_text(&contract.target_revision),
        hex_encode_digest(&contract.plan_digest),
        format_duration_ms(contract.time_limit_ms),
        format_money_minor(&contract.currency, contract.spent_minor),
        format_money_minor(&contract.currency, contract.spend_ceiling_minor),
        join_redacted(&contract.readable_scopes),
        join_redacted(&contract.writable_scopes),
        join_redacted(&contract.allowed_hosts),
        join_redacted(&contract.allowed_effects),
        join_redacted(&contract.exclusions),
        join_redacted(&contract.success_checks),
        join_redacted(&contract.recovery_limits),
    );
    if !contract.unresolved_requirements.is_empty() {
        let _ = writeln!(
            out,
            "! UNRESOLVED REQUIREMENTS: {}",
            join_redacted(&contract.unresolved_requirements)
        );
    }
    if !contract.affected_recipients.is_empty() {
        let _ = writeln!(
            out,
            "! AFFECTED RECIPIENTS: {}",
            join_redacted(&contract.affected_recipients)
        );
    }
    if !contract.irreversible_actions.is_empty() {
        let _ = writeln!(
            out,
            "! IRREVERSIBLE ACTIONS: {}",
            join_redacted(&contract.irreversible_actions)
        );
    }
    if !contract.amendments.is_empty() {
        let _ = writeln!(out, "Amendments: {}", contract.amendments.len());
    }
    out
}

/// Renders contracted outcomes side-by-side with actual recorded [`ProofReceipt`]s.
pub fn render_contract_vs_receipts(
    contract: &AgentContract,
    receipts: &[ProofReceipt],
    skipped: &[SkippedStepRecord],
) -> String {
    let mut out = String::new();
    let fresh_verified = receipts
        .iter()
        .filter(|r| r.state == ReceiptState::Verified && !r.historical_stale)
        .count();
    let stale = receipts.iter().filter(|r| r.historical_stale).count();
    let unknown = receipts
        .iter()
        .filter(|r| r.state == ReceiptState::Unknown)
        .count();
    let failed = receipts
        .iter()
        .filter(|r| r.state == ReceiptState::Failed)
        .count();
    let _ = writeln!(
        out,
        "Contract #{} v{} [{}] vs Actual Receipts\nContracted: objective={} | target_rev={} | budget={} / {}\nContracted success checks: {}\nActual receipts: total={} fresh_verified={} stale={} unknown={} failed={} skipped={} completed_effects={}",
        contract.contract_id,
        contract.version,
        contract.status.as_str(),
        redact_sensitive_text(&contract.objective),
        redact_sensitive_text(&contract.target_revision),
        format_money_minor(&contract.currency, contract.spent_minor),
        format_money_minor(&contract.currency, contract.spend_ceiling_minor),
        join_redacted(&contract.success_checks),
        receipts.len(),
        fresh_verified,
        stale,
        unknown,
        failed,
        skipped.len(),
        contract.completed_effects.len()
    );
    for r in receipts {
        let _ = writeln!(
            out,
            "  - receipt #{} [{}] op={} target={} rev={}{}",
            r.receipt_id,
            r.state.as_str(),
            redact_sensitive_text(&r.operation_id),
            redact_sensitive_text(&r.authorized_target),
            redact_sensitive_text(&r.input_revision),
            if r.historical_stale { " [STALE]" } else { "" }
        );
    }
    if !contract.cancelled_step_ids.is_empty() {
        let _ = writeln!(
            out,
            "Cancelled pending steps: {}",
            join_redacted(&contract.cancelled_step_ids)
        );
    }
    if !contract.completed_effects.is_empty() {
        let _ = writeln!(out, "Preserved completed external effects:");
        for eff in &contract.completed_effects {
            let _ = writeln!(
                out,
                "  - op={} target={} effect={} tick={}",
                redact_sensitive_text(&eff.operation_id),
                redact_sensitive_text(&eff.target),
                redact_sensitive_text(&eff.effect),
                eff.completed_tick
            );
        }
    }
    out
}

fn clean_digest_field(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CONTRACT_TEXT_LEN)
        .collect()
}

fn join_redacted(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("(none)");
    }
    let mut out = String::new();
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&redact_sensitive_text(item));
    }
    out
}
