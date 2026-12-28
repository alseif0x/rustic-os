// SPDX-License-Identifier: Apache-2.0
//! Per-space [`ContinuumPrivacyPolicy`], non-overridable structural exclusions (`ADR-0002`,
//! `ADR-0007`), secret/synthetic marker detection and redaction, and owner manual-op control.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::normalize_workspace_path;

use crate::context_deltas::is_vault_context_path;
use crate::mission::path_within_scope;
use crate::receipts::redact_sensitive_text;

use super::{
    CaptureSourceKind, ExclusionReason, MAX_METADATA_NOTE_LEN, MAX_SCOPES_PER_POLICY,
    MAX_SPACE_ID_LEN, MAX_SYNTHETIC_MARKERS, ManualFileOpKind, PrivacyError,
};

/// Built-in sensitive marker prefixes that are structurally excluded and redacted.
const BUILTIN_EXACT_SUBSTRING_MARKERS: &[&str] = &["SYNTHETIC_SECRET_"];

/// Built-in case-insensitive protected prompt identifier prefixes (`ADR-0007`).
const PROTECTED_PROMPT_TOKENS: &[&str] = &[
    "trusted_prompt_",
    "login_auth_",
    "trusted_system_prompt",
    "trusted-system-prompt",
];

/// Coarse permission tier words structurally forbidden under `ADR-0002`.
const FORBIDDEN_COARSE_TIERS: &[&str] = &[
    "low",
    "medium",
    "high",
    "total",
    "tier",
    "level",
    "trust",
    "trust_level",
    "permission_level",
    "unrestricted",
    "unlimited",
    "all",
    "*",
];

/// Per-space privacy, scope, retention quota, and owner-control policy for Continuum.
///
/// Local recovery is strictly non-AI and independent of agent memory
/// (`independent_of_agent_memory` MUST always be `true`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContinuumPrivacyPolicy {
    pub space_id: String,
    pub capture_enabled: bool,
    pub included_scopes: Vec<String>,
    pub excluded_scopes: Vec<String>,
    pub max_journal_bytes: usize,
    pub max_pinned_bytes: usize,
    pub max_age_ticks: u64,
    pub independent_of_agent_memory: bool,
    pub synthetic_secret_markers: Vec<String>,
}

impl ContinuumPrivacyPolicy {
    /// Creates a validated per-space policy with `independent_of_agent_memory = true`.
    pub fn new(
        space_id: impl Into<String>,
        included_scopes: Vec<String>,
        excluded_scopes: Vec<String>,
        max_journal_bytes: usize,
        max_pinned_bytes: usize,
        max_age_ticks: u64,
    ) -> Result<Self, PrivacyError> {
        let policy = Self {
            space_id: space_id.into(),
            capture_enabled: true,
            included_scopes,
            excluded_scopes,
            max_journal_bytes,
            max_pinned_bytes,
            max_age_ticks,
            independent_of_agent_memory: true,
            synthetic_secret_markers: Vec::new(),
        };
        policy.validated()
    }

    /// Appends a configurable synthetic test secret marker and validates the policy.
    pub fn with_synthetic_marker(
        mut self,
        marker: impl Into<String>,
    ) -> Result<Self, PrivacyError> {
        let m = marker.into();
        validate_synthetic_marker(&m)?;
        if self.synthetic_secret_markers.len() >= MAX_SYNTHETIC_MARKERS {
            return Err(PrivacyError::TooManySyntheticMarkers);
        }
        if !self.synthetic_secret_markers.iter().any(|x| x == &m) {
            self.synthetic_secret_markers.push(m);
        }
        Ok(self)
    }

    /// Validates all policy fields fail-closed and returns a normalized copy.
    pub fn validated(&self) -> Result<Self, PrivacyError> {
        if !self.independent_of_agent_memory {
            return Err(PrivacyError::AgentMemoryCouplingForbidden);
        }
        let space_id = validate_space_id(&self.space_id)?;
        if self.included_scopes.len() > MAX_SCOPES_PER_POLICY
            || self.excluded_scopes.len() > MAX_SCOPES_PER_POLICY
        {
            return Err(PrivacyError::TooManyScopes);
        }
        if self.synthetic_secret_markers.len() > MAX_SYNTHETIC_MARKERS {
            return Err(PrivacyError::TooManySyntheticMarkers);
        }

        let mut norm_included = Vec::with_capacity(self.included_scopes.len());
        for raw in &self.included_scopes {
            if is_coarse_tier_token(raw) {
                return Err(PrivacyError::CoarseTierForbidden);
            }
            let norm = normalize_workspace_path(raw).map_err(|_| PrivacyError::InvalidScope)?;
            if norm == "/" {
                return Err(PrivacyError::WildcardScopeForbidden);
            }
            if is_hard_excluded_path(&norm).is_some() {
                return Err(PrivacyError::HardExcludedScopeForbidden);
            }
            if !norm_included.iter().any(|s| s == &norm) {
                norm_included.push(norm);
            }
        }

        let mut norm_excluded = Vec::with_capacity(self.excluded_scopes.len());
        for raw in &self.excluded_scopes {
            if is_coarse_tier_token(raw) {
                return Err(PrivacyError::CoarseTierForbidden);
            }
            let norm = normalize_workspace_path(raw).map_err(|_| PrivacyError::InvalidScope)?;
            if !norm_excluded.iter().any(|s| s == &norm) {
                norm_excluded.push(norm);
            }
        }

        let mut markers = Vec::with_capacity(self.synthetic_secret_markers.len());
        for m in &self.synthetic_secret_markers {
            validate_synthetic_marker(m)?;
            if !markers.iter().any(|x| x == m) {
                markers.push(m.clone());
            }
        }

        Ok(Self {
            space_id,
            capture_enabled: self.capture_enabled,
            included_scopes: norm_included,
            excluded_scopes: norm_excluded,
            max_journal_bytes: self.max_journal_bytes,
            max_pinned_bytes: self.max_pinned_bytes,
            max_age_ticks: self.max_age_ticks,
            independent_of_agent_memory: true,
            synthetic_secret_markers: markers,
        })
    }
}

/// Manual user file operations ALWAYS remain available even when `policy.capture_enabled == false`.
///
/// Disabling Continuum capture suppresses optional Plane 1 journaling only; it never blocks
/// direct owner file operations.
pub const fn execute_manual_file_op_allowed(
    _policy: &ContinuumPrivacyPolicy,
    _op: ManualFileOpKind,
) -> bool {
    true
}

/// Checks whether a normalized or raw path falls under a non-overridable structural exclusion.
///
/// Hard exclusions cover:
/// - `/vault`, `/vault/...`, `/var/vault.rfsenc`, `/missions/<id>/vault/...`
/// - `/etc/shadow`, `/etc/shadow/...`, `/etc/shadow-`, `/etc/keyring`, `/etc/keyring/...`
///   (and their mission-branch counterparts)
/// - `ADR-0007` protected prompt namespaces and identifiers (`TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`)
/// - Raw input stream device/sys namespaces (`/dev/input`, `/dev/hidraw`, `/sys/raw-input`)
pub fn is_hard_excluded_path(raw_path: &str) -> Option<ExclusionReason> {
    let norm = match normalize_workspace_path(raw_path) {
        Ok(p) => p,
        Err(_) => return Some(ExclusionReason::InvalidPath),
    };

    if is_vault_context_path(&norm) || is_branch_subpath(&norm, "/vault") {
        return Some(ExclusionReason::ProtectedVaultPath);
    }

    if path_within_scope(&norm, "/etc/shadow")
        || norm == "/etc/shadow-"
        || path_within_scope(&norm, "/etc/keyring")
        || is_branch_subpath(&norm, "/etc/shadow")
        || is_branch_subpath(&norm, "/etc/keyring")
    {
        return Some(ExclusionReason::ProtectedSystemSecretPath);
    }

    if path_within_scope(&norm, "/sys/trusted-prompt")
        || path_within_scope(&norm, "/sys/trusted_prompt")
        || contains_protected_prompt_token(&norm)
    {
        return Some(ExclusionReason::ProtectedPrompt);
    }

    if path_within_scope(&norm, "/dev/input")
        || path_within_scope(&norm, "/dev/hidraw")
        || path_within_scope(&norm, "/sys/raw-input")
        || path_within_scope(&norm, "/sys/raw_input")
    {
        return Some(ExclusionReason::RawInputStream);
    }

    None
}

/// Returns `true` when `text` contains any built-in secret marker (`sk-`, `ghp_`, `Bearer `,
/// `token=`, `password=`, `SYNTHETIC_SECRET_`), protected prompt token, protected path, or
/// caller-configured synthetic secret marker.
pub fn contains_sensitive_marker(text: &str, extra_markers: &[String]) -> bool {
    if text.is_empty() {
        return false;
    }

    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if !text.is_char_boundary(i) {
            continue;
        }
        let rest = &text[i..];
        if starts_with_ascii_ci(rest, "bearer ")
            || starts_with_ascii_ci(rest, "token=")
            || starts_with_ascii_ci(rest, "password=")
        {
            return true;
        }
        if (rest.starts_with("sk-") || rest.starts_with("ghp_")) && is_token_boundary(bytes, i) {
            return true;
        }
        if (rest.starts_with("/vault") && is_path_prefix_boundary(rest, 6))
            || (rest.starts_with("/etc/shadow") && is_path_prefix_boundary(rest, 11))
            || (rest.starts_with("/etc/keyring") && is_path_prefix_boundary(rest, 12))
        {
            return true;
        }
    }

    for marker in BUILTIN_EXACT_SUBSTRING_MARKERS {
        if contains_ascii_ci(text, marker) {
            return true;
        }
    }
    if contains_protected_prompt_token(text) {
        return true;
    }
    for marker in extra_markers {
        if !marker.is_empty() && (text.contains(marker.as_str()) || contains_ascii_ci(text, marker))
        {
            return true;
        }
    }
    false
}

/// Strictly redacts built-in secrets, protected paths (`/vault`, `/etc/shadow`, `/etc/keyring`),
/// `ADR-0007` prompt tokens, `SYNTHETIC_SECRET_*`, and all configurable `extra_markers`.
pub fn redact_continuum_text(input: &str, extra_markers: &[String]) -> String {
    let base = redact_sensitive_text(input);
    let mut out = String::with_capacity(base.len());
    let mut i = 0usize;
    let bytes = base.as_bytes();

    while i < bytes.len() {
        let rest = &base[i..];
        if rest.starts_with("/etc/shadow") && is_path_prefix_boundary(rest, 11) {
            out.push_str("[REDACTED:/etc/shadow]");
            i += 11 + consume_token_tail(&base[i + 11..]);
            continue;
        }
        if rest.starts_with("/etc/keyring") && is_path_prefix_boundary(rest, 12) {
            out.push_str("[REDACTED:/etc/keyring]");
            i += 12 + consume_token_tail(&base[i + 12..]);
            continue;
        }
        if starts_with_ascii_ci(rest, "SYNTHETIC_SECRET_") {
            out.push_str("[REDACTED:synthetic]");
            i += "SYNTHETIC_SECRET_".len() + consume_token_tail(&base[i + 17..]);
            continue;
        }
        if let Some(tok_len) = match_protected_prompt_prefix(rest) {
            out.push_str("[REDACTED:protected_prompt]");
            i += tok_len + consume_token_tail(&base[i + tok_len..]);
            continue;
        }
        if let Some(m_len) = match_extra_marker_prefix(rest, extra_markers) {
            out.push_str("[REDACTED:marker]");
            i += m_len + consume_token_tail(&base[i + m_len..]);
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

/// Evaluates whether a candidate capture event is permitted under non-overridable structural
/// exclusions, current revocation state, and the per-space [`ContinuumPrivacyPolicy`].
///
/// Returns the canonical normalized path on success, or an opaque [`ExclusionReason`] on drop.
pub fn evaluate_capture_eligibility(
    policy: &ContinuumPrivacyPolicy,
    revoked_scopes: &BTreeSet<String>,
    source_kind: CaptureSourceKind,
    raw_path: &str,
    revision_id: &str,
    metadata_note: &str,
    content_probe: Option<&str>,
) -> Result<String, ExclusionReason> {
    match source_kind {
        CaptureSourceKind::WorkspaceFile => {}
        CaptureSourceKind::ProtectedPrompt => return Err(ExclusionReason::ProtectedPrompt),
        CaptureSourceKind::RawInputStream => return Err(ExclusionReason::RawInputStream),
        CaptureSourceKind::CredentialStore => return Err(ExclusionReason::CredentialMaterial),
        CaptureSourceKind::UnrelatedAppData => return Err(ExclusionReason::UnrelatedAppData),
    }

    let norm_path = normalize_workspace_path(raw_path).map_err(|_| ExclusionReason::InvalidPath)?;
    if let Some(hard_reason) = is_hard_excluded_path(&norm_path) {
        return Err(hard_reason);
    }

    let markers = &policy.synthetic_secret_markers;
    if contains_sensitive_marker(&norm_path, markers)
        || contains_sensitive_marker(revision_id, markers)
        || contains_sensitive_marker(metadata_note, markers)
        || content_probe.is_some_and(|p| contains_sensitive_marker(p, markers))
    {
        return Err(ExclusionReason::SensitiveSecretMarker);
    }

    if !policy.capture_enabled {
        return Err(ExclusionReason::CaptureDisabled);
    }
    if revoked_scopes
        .iter()
        .any(|revoked| path_within_scope(&norm_path, revoked))
    {
        return Err(ExclusionReason::SourceRevoked);
    }
    if policy
        .excluded_scopes
        .iter()
        .any(|excl| path_within_scope(&norm_path, excl))
    {
        return Err(ExclusionReason::UserExcludedScope);
    }
    if !policy
        .included_scopes
        .iter()
        .any(|incl| path_within_scope(&norm_path, incl))
    {
        return Err(ExclusionReason::OutsideIncludedScope);
    }

    Ok(norm_path)
}

pub(crate) fn validate_space_id(raw: &str) -> Result<String, PrivacyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SPACE_ID_LEN
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PrivacyError::InvalidSpaceId);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(PrivacyError::CoarseTierForbidden);
    }
    Ok(String::from(trimmed))
}

pub(crate) fn validate_synthetic_marker(raw: &str) -> Result<(), PrivacyError> {
    if raw.is_empty() || raw.len() > 128 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PrivacyError::InvalidSyntheticMarker);
    }
    Ok(())
}

pub(crate) fn sanitize_metadata_note(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_METADATA_NOTE_LEN)
        .collect()
}

pub(crate) fn is_coarse_tier_token(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    FORBIDDEN_COARSE_TIERS.contains(&lower.as_str())
}

fn is_branch_subpath(norm: &str, suffix_prefix: &str) -> bool {
    let Some(rest) = norm.strip_prefix("/missions/") else {
        return false;
    };
    let Some(slash) = rest.find('/') else {
        return false;
    };
    let id_part = &rest[..slash];
    if id_part.is_empty() || !id_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let logical = &rest[slash..];
    path_within_scope(logical, suffix_prefix)
        || (suffix_prefix == "/etc/shadow" && logical == "/etc/shadow-")
}

fn contains_protected_prompt_token(text: &str) -> bool {
    PROTECTED_PROMPT_TOKENS
        .iter()
        .any(|tok| contains_ascii_ci(text, tok))
}

fn match_protected_prompt_prefix(rest: &str) -> Option<usize> {
    PROTECTED_PROMPT_TOKENS
        .iter()
        .find(|tok| starts_with_ascii_ci(rest, tok))
        .map(|tok| tok.len())
}

fn match_extra_marker_prefix(rest: &str, markers: &[String]) -> Option<usize> {
    for m in markers {
        if !m.is_empty() && (rest.starts_with(m.as_str()) || starts_with_ascii_ci(rest, m)) {
            return Some(m.len());
        }
    }
    None
}

fn is_token_boundary(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn is_path_prefix_boundary(rest: &str, prefix_len: usize) -> bool {
    match rest.as_bytes().get(prefix_len) {
        None | Some(b'/') => true,
        Some(b) => !b.is_ascii_alphanumeric() && *b != b'_' && *b != b'-',
    }
}

fn starts_with_ascii_ci(haystack: &str, needle: &str) -> bool {
    let len = needle.len();
    haystack.len() >= len
        && haystack.is_char_boundary(len)
        && haystack[..len].eq_ignore_ascii_case(needle)
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let nlen = needle.len();
    if nlen == 0 || haystack.len() < nlen {
        return false;
    }
    for i in 0..=(haystack.len() - nlen) {
        if haystack.is_char_boundary(i)
            && haystack.is_char_boundary(i + nlen)
            && haystack[i..i + nlen].eq_ignore_ascii_case(needle)
        {
            return true;
        }
    }
    false
}

fn consume_token_tail(rest: &str) -> usize {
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
