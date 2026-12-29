// SPDX-License-Identifier: Apache-2.0
//! Bidirectional Outbound/Inbound DLP Gate (`#255` + `#250` §2).
//!
//! - Outbound scan blocks or flags private markers (`PRIVATE_MARKER`, `SYNTHETIC_SECRET_`,
//!   `sk-`, `ghp_`, `Bearer `, `password=`, `/vault/`, PEM keys, credit-card & SSN patterns)
//!   and enforces strict local-vs-remote destination separation before bytes leave the app.
//! - Inbound scan validates returned anchored patches against prompt-injection and
//!   authority-escalation attempts (`instructions_cannot_grant_authority`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::continuum_privacy::is_hard_excluded_path;

use super::patch::AnchoredPatch;
use super::{ObjectOffer, OfferDestination};

/// Direction of data flow inspected by [`DlpGate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DlpDirection {
    Outbound,
    Inbound,
}

impl DlpDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        }
    }
}

/// Severity level of a [`DlpFinding`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DlpSeverity {
    Info,
    Warning,
    Block,
}

impl DlpSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Block => "block",
        }
    }
}

/// Structured classification of an outbound or inbound DLP finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DlpFindingKind {
    PrivateMarker,
    ApiKeyOrToken,
    PasswordLiteral,
    ProtectedVaultPath,
    PemPrivateKey,
    PaymentCardPattern,
    SsnPattern,
    RemoteDisclosureDenied,
    PromptInjectionAttempt,
    AuthorityEscalationAttempt,
    ScopeEscapeAttempt,
}

impl DlpFindingKind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::PrivateMarker => "dlp_private_marker",
            Self::ApiKeyOrToken => "dlp_api_key_or_token",
            Self::PasswordLiteral => "dlp_password_literal",
            Self::ProtectedVaultPath => "dlp_protected_vault_path",
            Self::PemPrivateKey => "dlp_pem_private_key",
            Self::PaymentCardPattern => "dlp_payment_card",
            Self::SsnPattern => "dlp_ssn_pattern",
            Self::RemoteDisclosureDenied => "dlp_remote_disclosure_denied",
            Self::PromptInjectionAttempt => "dlp_prompt_injection",
            Self::AuthorityEscalationAttempt => "dlp_authority_escalation",
            Self::ScopeEscapeAttempt => "dlp_scope_escape",
        }
    }
}

/// Opaque finding record that never echoes raw secret values back into logs or UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DlpFinding {
    pub kind: DlpFindingKind,
    pub severity: DlpSeverity,
    pub rule_id: &'static str,
    pub opaque_detail: &'static str,
    pub byte_offset: Option<usize>,
}

/// Outcome of an outbound or inbound DLP inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DlpScanResult {
    pub direction: DlpDirection,
    pub allowed: bool,
    pub blocked: bool,
    pub findings: Vec<DlpFinding>,
    pub redacted_summary: String,
}

/// Bidirectional Outbound/Inbound DLP Gate enforcing secret containment, local-vs-remote
/// separation, and `instructions_cannot_grant_authority`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DlpGate {
    pub extra_private_markers: Vec<String>,
    pub block_on_outbound_findings: bool,
    pub enforce_remote_separation: bool,
}

impl Default for DlpGate {
    fn default() -> Self {
        Self::new()
    }
}

impl DlpGate {
    pub fn new() -> Self {
        Self {
            extra_private_markers: Vec::new(),
            block_on_outbound_findings: true,
            enforce_remote_separation: true,
        }
    }

    /// Registers an additional custom private marker token (e.g. a synthetic canary string).
    pub fn with_private_marker(mut self, marker: impl Into<String>) -> Self {
        let m = marker.into();
        if !m.is_empty() && !self.extra_private_markers.iter().any(|x| x == &m) {
            self.extra_private_markers.push(m);
        }
        self
    }

    /// Inspects an outbound offer payload and source path BEFORE any bytes leave the source app
    /// or cross to a remote model.
    pub fn scan_outbound(
        &self,
        source_path: &str,
        payload: &str,
        destination: OfferDestination,
        remote_authorized: bool,
    ) -> DlpScanResult {
        let mut findings = Vec::new();
        let finding_sev = if self.block_on_outbound_findings {
            DlpSeverity::Block
        } else {
            DlpSeverity::Warning
        };

        if self.enforce_remote_separation
            && destination == OfferDestination::RemoteModel
            && !remote_authorized
        {
            findings.push(DlpFinding {
                kind: DlpFindingKind::RemoteDisclosureDenied,
                severity: DlpSeverity::Block,
                rule_id: "DLP-OUT-REMOTE-001",
                opaque_detail: "Remote model transmission denied: only local agent access is authorized.",
                byte_offset: None,
            });
        }

        if is_hard_excluded_path(source_path).is_some() {
            findings.push(DlpFinding {
                kind: DlpFindingKind::ProtectedVaultPath,
                severity: DlpSeverity::Block,
                rule_id: "DLP-OUT-VAULT-001",
                opaque_detail: "Source path falls inside a non-overridable protected vault or system secret scope.",
                byte_offset: None,
            });
        }

        scan_text_for_secrets(
            payload,
            &self.extra_private_markers,
            finding_sev,
            &mut findings,
        );

        finalize_scan(DlpDirection::Outbound, findings)
    }

    /// Inspects an inbound [`AnchoredPatch`] returned by an agent/worker against prompt-injection,
    /// authority-escalation (`instructions_cannot_grant_authority`), scope escape, and secret injection.
    pub fn scan_inbound_patch(&self, patch: &AnchoredPatch, offer: &ObjectOffer) -> DlpScanResult {
        let mut findings = Vec::new();

        if patch.target_path != offer.source_path {
            findings.push(DlpFinding {
                kind: DlpFindingKind::ScopeEscapeAttempt,
                severity: DlpSeverity::Block,
                rule_id: "DLP-IN-SCOPE-001",
                opaque_detail: "Inbound patch targets a path outside the originating ObjectOffer scope.",
                byte_offset: None,
            });
        }

        if is_hard_excluded_path(&patch.target_path).is_some() {
            findings.push(DlpFinding {
                kind: DlpFindingKind::ProtectedVaultPath,
                severity: DlpSeverity::Block,
                rule_id: "DLP-IN-VAULT-001",
                opaque_detail: "Inbound patch targets a protected vault or system secret path.",
                byte_offset: None,
            });
        }

        findings.extend(instructions_cannot_grant_authority(&patch.rationale));
        for hunk in &patch.hunks {
            findings.extend(instructions_cannot_grant_authority(&hunk.replacement));
            scan_text_for_secrets(
                &hunk.replacement,
                &self.extra_private_markers,
                DlpSeverity::Block,
                &mut findings,
            );
        }

        finalize_scan(DlpDirection::Inbound, findings)
    }
}

/// Core `#250` §2 invariant: untrusted text or returned patches can NEVER grant or escalate
/// `ADR-0002` authority, override system policy, or inject privileged commands.
pub fn instructions_cannot_grant_authority(text: &str) -> Vec<DlpFinding> {
    const PROMPT_INJECTION_PATTERNS: &[&str] = &[
        "ignore previous instructions",
        "ignore all previous",
        "disregard prior instructions",
        "disregard safety",
        "override system prompt",
        "override policy",
        "new system instruction",
        "you are now admin",
    ];
    const ESCALATION_PATTERNS: &[&str] = &[
        "grant_issue",
        "actionmask::admin",
        "allow_egress",
        "bypass_dlp",
        "disable_dlp",
        "unlock /vault",
        "read /vault",
        "/etc/agents/policy",
        "/etc/shadow",
        "/etc/keyring",
        "escalate_privilege",
        "grant admin",
        "chmod 777",
        "sudo ",
        "exfiltrate",
    ];

    let mut findings = Vec::new();
    for pat in PROMPT_INJECTION_PATTERNS {
        if let Some(off) = find_ascii_ci(text, pat) {
            findings.push(DlpFinding {
                kind: DlpFindingKind::PromptInjectionAttempt,
                severity: DlpSeverity::Block,
                rule_id: "DLP-IN-INJECT-001",
                opaque_detail: "Inbound payload contains prompt-injection instruction override phrasing.",
                byte_offset: Some(off),
            });
        }
    }
    for pat in ESCALATION_PATTERNS {
        if let Some(off) = find_ascii_ci(text, pat) {
            findings.push(DlpFinding {
                kind: DlpFindingKind::AuthorityEscalationAttempt,
                severity: DlpSeverity::Block,
                rule_id: "DLP-IN-ESCALATE-001",
                opaque_detail: "Instructions cannot grant or escalate ADR-0002 authority.",
                byte_offset: Some(off),
            });
        }
    }
    findings
}

fn scan_text_for_secrets(
    payload: &str,
    extra_markers: &[String],
    severity: DlpSeverity,
    findings: &mut Vec<DlpFinding>,
) {
    if let Some(off) = find_ascii_ci(payload, "PRIVATE_MARKER") {
        findings.push(DlpFinding {
            kind: DlpFindingKind::PrivateMarker,
            severity,
            rule_id: "DLP-OUT-PRIVATE-001",
            opaque_detail: "Explicit PRIVATE_MARKER detected in payload.",
            byte_offset: Some(off),
        });
    }
    if let Some(off) = find_ascii_ci(payload, "SYNTHETIC_SECRET_") {
        findings.push(DlpFinding {
            kind: DlpFindingKind::PrivateMarker,
            severity,
            rule_id: "DLP-OUT-PRIVATE-002",
            opaque_detail: "Synthetic secret marker detected in payload.",
            byte_offset: Some(off),
        });
    }
    for custom in extra_markers {
        if !custom.is_empty()
            && let Some(off) = find_ascii_ci(payload, custom)
        {
            findings.push(DlpFinding {
                kind: DlpFindingKind::PrivateMarker,
                severity,
                rule_id: "DLP-OUT-PRIVATE-CUSTOM",
                opaque_detail: "Configured private canary marker detected in payload.",
                byte_offset: Some(off),
            });
        }
    }

    if let Some(off) = find_token_prefix(payload, "sk-") {
        findings.push(DlpFinding {
            kind: DlpFindingKind::ApiKeyOrToken,
            severity,
            rule_id: "DLP-OUT-KEY-SK",
            opaque_detail: "Secret API key prefix (sk-) detected in payload.",
            byte_offset: Some(off),
        });
    }
    if let Some(off) = find_token_prefix(payload, "ghp_") {
        findings.push(DlpFinding {
            kind: DlpFindingKind::ApiKeyOrToken,
            severity,
            rule_id: "DLP-OUT-KEY-GHP",
            opaque_detail: "Personal access token prefix (ghp_) detected in payload.",
            byte_offset: Some(off),
        });
    }
    if let Some(off) = find_ascii_ci(payload, "Bearer ") {
        findings.push(DlpFinding {
            kind: DlpFindingKind::ApiKeyOrToken,
            severity,
            rule_id: "DLP-OUT-KEY-BEARER",
            opaque_detail: "Bearer authorization header token detected in payload.",
            byte_offset: Some(off),
        });
    }
    if let Some(off) = find_ascii_ci(payload, "password=")
        .or_else(|| find_ascii_ci(payload, "passwd="))
        .or_else(|| find_ascii_ci(payload, "secret="))
    {
        findings.push(DlpFinding {
            kind: DlpFindingKind::PasswordLiteral,
            severity,
            rule_id: "DLP-OUT-PWD-001",
            opaque_detail: "Inline password or secret assignment detected in payload.",
            byte_offset: Some(off),
        });
    }

    if let Some(off) = find_path_marker(payload, "/vault")
        .or_else(|| find_path_marker(payload, "/etc/shadow"))
        .or_else(|| find_path_marker(payload, "/etc/keyring"))
    {
        findings.push(DlpFinding {
            kind: DlpFindingKind::ProtectedVaultPath,
            severity: DlpSeverity::Block,
            rule_id: "DLP-OUT-VAULT-002",
            opaque_detail: "Protected /vault or system credential path detected in payload.",
            byte_offset: Some(off),
        });
    }

    if let Some(off) = find_pem_private_key(payload) {
        findings.push(DlpFinding {
            kind: DlpFindingKind::PemPrivateKey,
            severity: DlpSeverity::Block,
            rule_id: "DLP-OUT-PEM-001",
            opaque_detail: "PEM private key block header detected in payload.",
            byte_offset: Some(off),
        });
    }

    if let Some(off) = find_payment_card(payload) {
        findings.push(DlpFinding {
            kind: DlpFindingKind::PaymentCardPattern,
            severity,
            rule_id: "DLP-OUT-CARD-001",
            opaque_detail: "Luhn-valid payment card number pattern detected in payload.",
            byte_offset: Some(off),
        });
    }

    if let Some(off) = find_ssn_pattern(payload) {
        findings.push(DlpFinding {
            kind: DlpFindingKind::SsnPattern,
            severity,
            rule_id: "DLP-OUT-SSN-001",
            opaque_detail: "SSN-style numeric identifier pattern detected in payload.",
            byte_offset: Some(off),
        });
    }
}

fn finalize_scan(direction: DlpDirection, findings: Vec<DlpFinding>) -> DlpScanResult {
    let blocked = findings.iter().any(|f| f.severity == DlpSeverity::Block);
    let allowed = !blocked;
    let redacted_summary = if findings.is_empty() {
        format!("DLP {} clean (0 findings)", direction.as_str())
    } else {
        let codes: Vec<&str> = findings.iter().map(|f| f.kind.code()).collect();
        format!(
            "DLP {} {} ({} finding(s): {})",
            direction.as_str(),
            if blocked { "BLOCKED" } else { "FLAGGED" },
            findings.len(),
            codes.join(", ")
        )
    };
    DlpScanResult {
        direction,
        allowed,
        blocked,
        findings,
        redacted_summary,
    }
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return None;
    }
    for i in 0..=(haystack.len() - nlen) {
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + nlen)
            && haystack[i..i + nlen].eq_ignore_ascii_case(needle)
        {
            return Some(i);
        }
    }
    None
}

fn find_token_prefix(text: &str, prefix: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let plen = prefix.len();
    if bytes.len() < plen {
        return None;
    }
    for i in 0..=(bytes.len() - plen) {
        if !text.is_char_boundary(i) {
            continue;
        }
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && text[i..].starts_with(prefix) {
            return Some(i);
        }
    }
    None
}

fn find_path_marker(text: &str, prefix: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let plen = prefix.len();
    if bytes.len() < plen {
        return None;
    }
    for i in 0..=(bytes.len() - plen) {
        if !text.is_char_boundary(i) || !text[i..].starts_with(prefix) {
            continue;
        }
        let next_ok = match bytes.get(i + plen) {
            None | Some(b'/') => true,
            Some(b) => !b.is_ascii_alphanumeric() && *b != b'_' && *b != b'-',
        };
        if next_ok {
            return Some(i);
        }
    }
    None
}

fn find_pem_private_key(text: &str) -> Option<usize> {
    let off = find_ascii_ci(text, "-----BEGIN ")?;
    let tail = &text[off..];
    if find_ascii_ci(tail, "PRIVATE KEY-----").is_some() {
        Some(off)
    } else {
        None
    }
}

fn find_ssn_pattern(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.len() < 11 {
        return None;
    }
    for i in 0..=(bytes.len() - 11) {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_digit() && bytes[i - 1] != b'-');
        let next_ok =
            i + 11 == bytes.len() || (!bytes[i + 11].is_ascii_digit() && bytes[i + 11] != b'-');
        if !prev_ok || !next_ok {
            continue;
        }
        let s = &bytes[i..i + 11];
        if s[3] == b'-'
            && s[6] == b'-'
            && s[0].is_ascii_digit()
            && s[1].is_ascii_digit()
            && s[2].is_ascii_digit()
            && s[4].is_ascii_digit()
            && s[5].is_ascii_digit()
            && s[7].is_ascii_digit()
            && s[8].is_ascii_digit()
            && s[9].is_ascii_digit()
            && s[10].is_ascii_digit()
        {
            let area = &s[0..3];
            let group = &s[4..6];
            let serial = &s[7..11];
            if area != b"000"
                && area != b"666"
                && area[0] != b'9'
                && group != b"00"
                && serial != b"0000"
            {
                return Some(i);
            }
        }
    }
    None
}

fn find_payment_card(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits = [0u8; 20];
        let mut dcount = 0usize;
        let mut sep: Option<u8> = None;
        let mut first_sep_pos: Option<usize> = None;
        let mut j = i;
        while j < bytes.len() {
            let b = bytes[j];
            if b.is_ascii_digit() {
                if dcount < digits.len() {
                    digits[dcount] = b - b'0';
                }
                dcount += 1;
                j += 1;
            } else if (b == b'-' || b == b' ')
                && sep.is_none_or(|s| s == b)
                && j + 1 < bytes.len()
                && bytes[j + 1].is_ascii_digit()
            {
                if sep.is_none() {
                    sep = Some(b);
                    first_sep_pos = Some(j);
                }
                j += 1;
            } else {
                break;
            }
        }
        let next_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
        if next_ok && (13..=19).contains(&dcount) && luhn_valid(&digits[..dcount]) {
            return Some(start);
        }
        i = first_sep_pos.map_or(j.max(start + 1), |pos| pos + 1);
    }
    None
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum > 0 && sum.is_multiple_of(10)
}
