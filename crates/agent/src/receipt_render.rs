// SPDX-License-Identifier: Apache-2.0
//! Redaction, versioned export, and compact CLI rendering for [`ProofReceipt`]s (`#308`).

use alloc::string::String;
use core::fmt::Write as _;

use crate::receipts::{
    DestinationObservation, ProofReceipt, RECEIPT_SCHEMA_VERSION, ReceiptState, SkippedStepRecord,
};

/// Strictly redacts secrets (`sk-`, `ghp_`, `Bearer `, `token=`, `password=`, `/vault/...`).
pub fn redact_sensitive_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &input[i..];
        if let Some(n) = match_ascii_prefix(rest, "bearer ") {
            out.push_str("Bearer [REDACTED]");
            i += n + consume_secret_value(&input[i + n..]);
            continue;
        }
        if let Some(n) = match_ascii_prefix(rest, "token=") {
            out.push_str("token=[REDACTED]");
            i += n + consume_secret_value(&input[i + n..]);
            continue;
        }
        if let Some(n) = match_ascii_prefix(rest, "password=") {
            out.push_str("password=[REDACTED]");
            i += n + consume_secret_value(&input[i + n..]);
            continue;
        }
        if rest.starts_with("sk-") && is_token_boundary(bytes, i) {
            out.push_str("[REDACTED:sk]");
            i += 3 + consume_secret_value(&input[i + 3..]);
            continue;
        }
        if rest.starts_with("ghp_") && is_token_boundary(bytes, i) {
            out.push_str("[REDACTED:ghp]");
            i += 4 + consume_secret_value(&input[i + 4..]);
            continue;
        }
        if rest.starts_with("/vault") && is_vault_prefix(rest) {
            out.push_str("[REDACTED:/vault]");
            i += 6 + consume_path_tail(&input[i + 6..]);
            continue;
        }

        let ch = rest.chars().next().expect("valid utf-8 boundary");
        out.push(if ch == '\n' || !ch.is_control() {
            ch
        } else {
            ' '
        });
        i += ch.len_utf8();
    }
    out
}

/// Returns a redacted deep clone of `receipt` safe for export or display.
pub fn redact_receipt(receipt: &ProofReceipt) -> ProofReceipt {
    let mut r = receipt.clone();
    r.operation_id = redact_sensitive_text(&r.operation_id);
    r.step_id = redact_sensitive_text(&r.step_id);
    r.actor = redact_sensitive_text(&r.actor);
    r.authorized_target = redact_sensitive_text(&r.authorized_target);
    r.input_revision = redact_sensitive_text(&r.input_revision);
    r.expected_effect = redact_sensitive_text(&r.expected_effect);
    r.model_statement = r.model_statement.as_deref().map(redact_sensitive_text);
    r.destination_observation =
        r.destination_observation
            .as_ref()
            .map(|o| DestinationObservation {
                service_name: redact_sensitive_text(&o.service_name),
                observed_state: redact_sensitive_text(&o.observed_state),
                observed_revision: o.observed_revision.as_deref().map(redact_sensitive_text),
                status_code: o.status_code,
                detail: redact_sensitive_text(&o.detail),
            });
    r
}

/// Exports versioned, strictly redacted receipts and skipped steps in canonical text form.
pub fn export_redacted_receipts(
    receipts: &[ProofReceipt],
    skipped: &[SkippedStepRecord],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "schema_version={RECEIPT_SCHEMA_VERSION}\nreceipt_count={} skipped_count={}",
        receipts.len(),
        skipped.len()
    );
    for raw in receipts {
        let r = redact_receipt(raw);
        let _ = writeln!(
            out,
            "[receipt #{}]\noperation_id={}\nstep_id={}\nattempt={}\nactor={}\nauthorized_target={}\ninput_revision={}\nstarted_tick={}\nexpected_effect={}\nverification_method={}\nstate={}\nhistorical_stale={}\ndependent_work_paused={}\nrequires_human_confirmation_before_retry={}",
            r.receipt_id,
            r.operation_id,
            r.step_id,
            r.attempt,
            r.actor,
            r.authorized_target,
            r.input_revision,
            r.started_tick,
            r.expected_effect,
            r.verification_method.as_str(),
            r.state.as_str(),
            r.historical_stale,
            r.dependent_work_paused,
            r.requires_human_confirmation_before_retry
        );
        if let Some(mid) = r.mission_id {
            let _ = writeln!(out, "mission_id={mid}");
        }
        if let Some(done) = r.completed_tick {
            let _ = writeln!(out, "completed_tick={done}");
        }
        if let Some(orig) = r.original_outcome {
            let _ = writeln!(out, "original_outcome={}", orig.as_str());
        }
        if let Some(cid) = r.compensation_receipt_id {
            let _ = writeln!(out, "compensation_receipt_id={cid}");
        }
        if let Some(ref stmt) = r.model_statement {
            let _ = writeln!(out, "model_statement={stmt}");
        }
        if let Some(ref obs) = r.destination_observation {
            let _ = writeln!(
                out,
                "destination.service_name={}\ndestination.observed_state={}\ndestination.detail={}",
                obs.service_name, obs.observed_state, obs.detail
            );
            if let Some(ref rev) = obs.observed_revision {
                let _ = writeln!(out, "destination.observed_revision={rev}");
            }
            if let Some(code) = obs.status_code {
                let _ = writeln!(out, "destination.status_code={code}");
            }
        }
    }
    for s in skipped {
        let _ = writeln!(
            out,
            "[skipped] step_id={} tick={} reason={}",
            redact_sensitive_text(&s.step_id),
            s.tick,
            redact_sensitive_text(&s.reason)
        );
    }
    out
}

/// Renders a compact, strictly redacted CLI summary separating model statements from observations.
pub fn render_receipt_summary(receipts: &[ProofReceipt], skipped: &[SkippedStepRecord]) -> String {
    let (mut verified, mut failed, mut unknown, mut unverified, mut reverted, mut stale) =
        (0, 0, 0, 0, 0, 0);
    for r in receipts {
        match r.state {
            ReceiptState::Verified => verified += 1,
            ReceiptState::Failed => failed += 1,
            ReceiptState::Unknown => unknown += 1,
            ReceiptState::ExecutedUnverified => unverified += 1,
            ReceiptState::Reverted => reverted += 1,
            ReceiptState::Pending | ReceiptState::Running | ReceiptState::PartiallyCompleted => {}
        }
        stale += usize::from(r.historical_stale);
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Proof Receipts ({RECEIPT_SCHEMA_VERSION}): total={} verified={} unverified={} failed={} unknown={} reverted={} stale={} skipped={}",
        receipts.len(),
        verified,
        unverified,
        failed,
        unknown,
        reverted,
        stale,
        skipped.len()
    );
    for raw in receipts {
        let r = redact_receipt(raw);
        let _ = write!(
            out,
            "- #{} [{}] op={} step={} target={} rev={}",
            r.receipt_id,
            r.state.as_str(),
            r.operation_id,
            r.step_id,
            r.authorized_target,
            r.input_revision
        );
        if r.historical_stale {
            out.push_str(" [STALE]");
        }
        if r.dependent_work_paused {
            out.push_str(" [PAUSED]");
        }
        if r.requires_human_confirmation_before_retry {
            out.push_str(" [HUMAN_CONFIRM_RETRY]");
        }
        if let Some(orig) = r.original_outcome {
            let _ = write!(out, " [ORIG={}", orig.as_str());
            if let Some(cid) = r.compensation_receipt_id {
                let _ = write!(out, " COMP=#{cid}");
            }
            out.push(']');
        }
        out.push('\n');
        if let Some(ref obs) = r.destination_observation {
            let _ = writeln!(
                out,
                "    observed[{}]: state={} rev={} detail={}",
                obs.service_name,
                obs.observed_state,
                obs.observed_revision.as_deref().unwrap_or("-"),
                obs.detail
            );
        }
        if let Some(ref stmt) = r.model_statement {
            let _ = writeln!(out, "    model_claim (unverified): {stmt}");
        }
    }
    for s in skipped {
        let _ = writeln!(
            out,
            "- [skipped] step={} tick={} reason={}",
            redact_sensitive_text(&s.step_id),
            s.tick,
            redact_sensitive_text(&s.reason)
        );
    }
    out
}

fn match_ascii_prefix(haystack: &str, needle_lower: &str) -> Option<usize> {
    let len = needle_lower.len();
    (haystack.len() >= len
        && haystack.is_char_boundary(len)
        && haystack[..len].eq_ignore_ascii_case(needle_lower))
    .then_some(len)
}

fn is_token_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn is_vault_prefix(rest: &str) -> bool {
    match rest.as_bytes().get(6) {
        None | Some(b'/') => true,
        Some(b) => !b.is_ascii_alphanumeric() && *b != b'_' && *b != b'-',
    }
}

fn consume_secret_value(rest: &str) -> usize {
    let mut len = 0usize;
    for ch in rest.chars() {
        if ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>' | '&'
            )
        {
            break;
        }
        len += ch.len_utf8();
    }
    len
}

fn consume_path_tail(rest: &str) -> usize {
    let mut len = 0usize;
    for ch in rest.chars() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>')
        {
            break;
        }
        len += ch.len_utf8();
    }
    len
}
