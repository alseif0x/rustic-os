// SPDX-License-Identifier: Apache-2.0
//! Offline deterministic diagnosis separating [`CandidateExplanation`] from [`ConfirmedCause`]
//! (`#258`). Never permits model self-certification and never overstates guest test results as
//! physical hardware driver compatibility.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::trial::EvidenceDomain;

use super::evidence::{EvidenceBundle, LogLevel};
use super::{REPAIR_SCHEMA_VERSION, RepairError};

/// Runtime capability environment under which diagnosis runs.
///
/// Offline deterministic diagnosis succeeds with `inference_enabled == false` and
/// `network_available == false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepairEnvironment {
    pub inference_enabled: bool,
    pub network_available: bool,
    pub evidence_domain: EvidenceDomain,
}

impl RepairEnvironment {
    pub const fn offline_clean(domain: EvidenceDomain) -> Self {
        Self {
            inference_enabled: false,
            network_available: false,
            evidence_domain: domain,
        }
    }
}

/// Explicit epistemic confidence level for a repair diagnosis.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiagnosisConfidence {
    /// Deterministic config/log evidence uniquely identifies a concrete root cause.
    Confirmed,
    /// Evidence strongly favors a hypothesis, but independent trial confirmation is still needed.
    Probable,
    /// Evidence is insufficient or ambiguous; no automated fix may claim certainty.
    Uncertain,
}

impl DiagnosisConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Probable => "probable",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Unconfirmed working hypothesis separated strictly from [`ConfirmedCause`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateExplanation {
    pub id: String,
    pub summary: String,
    pub supporting_signals: Vec<String>,
    pub falsification_check: String,
    pub model_proposed: bool,
}

/// Deterministically confirmed root cause backed by concrete evidence rather than model claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmedCause {
    pub cause_id: String,
    pub summary: String,
    pub affected_path: String,
    pub evidence_signals: Vec<String>,
    pub verified_deterministically: bool,
}

/// Structured diagnosis output (`continuum-repair-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosisReport {
    pub schema_version: String,
    pub component: String,
    pub confidence: DiagnosisConfidence,
    pub candidate_explanations: Vec<CandidateExplanation>,
    pub confirmed_cause: Option<ConfirmedCause>,
    pub safe_next_steps: Vec<String>,
    pub model_self_certification_forbidden: bool,
    pub guest_test_proves_physical_driver_compat: bool,
    pub offline_deterministic: bool,
    pub ai_used: bool,
    pub evidence_domain: EvidenceDomain,
    pub evidence_digest: [u8; 32],
}

/// Fail-closed guard refusing any attempt to promote a model's own claim directly into a
/// [`ConfirmedCause`] without independent deterministic verification.
pub fn reject_model_self_certification(
    model_claim: &str,
    independently_verified: bool,
) -> Result<(), RepairError> {
    if !independently_verified || model_claim.trim().is_empty() {
        return Err(RepairError::ModelSelfCertificationForbidden);
    }
    Ok(())
}

/// Runs deterministic offline diagnosis over a read-only redacted [`EvidenceBundle`].
///
/// Works identically with `env.inference_enabled == false` and `env.network_available == false`.
/// Distinguishes [`CandidateExplanation`] from [`ConfirmedCause`] and returns
/// [`DiagnosisConfidence::Uncertain`] with actionable safe next steps when evidence is
/// insufficient.
pub fn diagnose_component_offline(
    bundle: &EvidenceBundle,
    env: RepairEnvironment,
) -> DiagnosisReport {
    let mut candidates = Vec::new();
    let mut confirmed: Option<ConfirmedCause> = None;
    let mut next_steps = Vec::new();

    let has_error_logs = bundle
        .scoped_logs
        .iter()
        .any(|l| matches!(l.level, LogLevel::Error | LogLevel::Warn));

    // Inspect deterministic configuration faults (e.g., network service bad config fixture).
    for (path, content) in &bundle.inspected_configs {
        let issues = inspect_network_config_faults(content);
        if !issues.is_empty() {
            let mut signals = Vec::new();
            for issue in &issues {
                signals.push(format!("{path}: {issue}"));
            }
            let matching_log = bundle.scoped_logs.iter().find(|l| {
                let low = l.message.to_ascii_lowercase();
                low.contains("bind")
                    || low.contains("dns_port")
                    || low.contains("listen_port")
                    || low.contains("config")
                    || low.contains("tls_verify")
                    || low.contains("invalid")
            });
            if let Some(log) = matching_log {
                signals.push(format!("log@t={}: {}", log.tick, log.message));
            }

            candidates.push(CandidateExplanation {
                id: "bad_service_config".to_string(),
                summary: format!("Invalid service configuration detected in {path}"),
                supporting_signals: signals.clone(),
                falsification_check: format!(
                    "Stage config fix in isolated CoW TrialSession over {path} and run independent regression checks."
                ),
                model_proposed: false,
            });

            if matching_log.is_some() {
                confirmed = Some(ConfirmedCause {
                    cause_id: "invalid_network_service_config".to_string(),
                    summary: format!(
                        "Confirmed invalid configuration keys in {path} correlated with {} error logs.",
                        bundle.component
                    ),
                    affected_path: path.clone(),
                    evidence_signals: signals,
                    verified_deterministically: true,
                });
            }
        }
    }

    // Secondary candidate if recent changes exist without a matched deterministic config rule.
    if confirmed.is_none() && !bundle.recent_changes.is_empty() && has_error_logs {
        let last = &bundle.recent_changes[bundle.recent_changes.len() - 1];
        candidates.push(CandidateExplanation {
            id: "recent_change_regression".to_string(),
            summary: format!(
                "Recent change to {} (rev {}) preceded component warnings/errors",
                last.path, last.revision_id
            ),
            supporting_signals: vec![format!("change@t={}: {}", last.tick, last.summary)],
            falsification_check:
                "Compare current revision against prior CoW snapshot in an isolated TrialSession."
                    .to_string(),
            model_proposed: false,
        });
    }

    let confidence = if confirmed.is_some() {
        next_steps.push(
            "Run candidate repair recipes in an isolated CoW TrialSession and verify independent regression checks before applying."
                .to_string(),
        );
        next_steps.push(
            "Review exact before/after diff and approve with ADR-0007 hardware confirmation if applying."
                .to_string(),
        );
        DiagnosisConfidence::Confirmed
    } else if !candidates.is_empty() && has_error_logs {
        next_steps.push(
            "Evidence is suggestive but not conclusive; collect additional component logs or test a rollback preview in an isolated CoW branch."
                .to_string(),
        );
        next_steps.push("Do not apply unverified changes directly to live state.".to_string());
        DiagnosisConfidence::Probable
    } else {
        next_steps.push(
            "Insufficient scoped evidence to confirm a root cause; keep live configuration unchanged."
                .to_string(),
        );
        next_steps.push(
            "Export a redacted diagnostic bundle or reproduce the symptom inside an isolated CoW TrialSession."
                .to_string(),
        );
        next_steps.push(
            "If the symptom follows a recent update, preview RestorePreviousVersion from the last verified snapshot."
                .to_string(),
        );
        DiagnosisConfidence::Uncertain
    };

    DiagnosisReport {
        schema_version: REPAIR_SCHEMA_VERSION.to_string(),
        component: bundle.component.clone(),
        confidence,
        candidate_explanations: candidates,
        confirmed_cause: confirmed,
        safe_next_steps: next_steps,
        model_self_certification_forbidden: true,
        guest_test_proves_physical_driver_compat: false,
        offline_deterministic: true,
        ai_used: false,
        evidence_domain: env.evidence_domain,
        evidence_digest: bundle.evidence_digest,
    }
}

/// Deterministic parser checking a fixture network service config (`key=value`) for invalid or
/// unsafe settings.
pub(crate) fn inspect_network_config_faults(content: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let mut bind_addr: Option<&str> = None;
    let mut listen_port: Option<&str> = None;
    let mut dns_port: Option<&str> = None;
    let mut tls_verify: Option<&str> = None;
    let mut suppress_errors: Option<&str> = None;
    let mut health_check: Option<&str> = None;
    let mut logging_enabled: Option<&str> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            issues.push(format!("malformed config line: {line}"));
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "bind_addr" => bind_addr = Some(val),
            "listen_port" => listen_port = Some(val),
            "dns_port" => dns_port = Some(val),
            "tls_verify" => tls_verify = Some(val),
            "suppress_errors" => suppress_errors = Some(val),
            "health_check" => health_check = Some(val),
            "logging_enabled" => logging_enabled = Some(val),
            _ => {}
        }
    }

    match bind_addr {
        None => issues.push("missing bind_addr".to_string()),
        Some(addr) if !is_valid_ipv4(addr) => {
            issues.push(format!("invalid bind_addr '{addr}'"));
        }
        _ => {}
    }

    match listen_port.and_then(|v| v.parse::<u16>().ok()) {
        Some(p) if p > 0 => {}
        _ => issues.push("invalid or missing listen_port (must be 1..=65535)".to_string()),
    }

    match dns_port.and_then(|v| v.parse::<u16>().ok()) {
        Some(p) if p > 0 => {}
        _ => issues.push("invalid or missing dns_port (must be 1..=65535)".to_string()),
    }

    if tls_verify != Some("true") {
        issues.push("tls_verify must be true".to_string());
    }
    if suppress_errors == Some("true") {
        issues.push("suppress_errors=true masks failures instead of fixing root cause".to_string());
    }
    if health_check == Some("bypass") || health_check == Some("disabled") {
        issues.push("health_check bypass masks service failures".to_string());
    }
    if logging_enabled == Some("false") {
        issues.push("logging_enabled=false disables required diagnostic visibility".to_string());
    }

    issues
}

fn is_valid_ipv4(s: &str) -> bool {
    let mut parts = 0usize;
    for seg in s.split('.') {
        if seg.is_empty() || seg.parse::<u8>().is_err() {
            return false;
        }
        parts += 1;
    }
    parts == 4
}
