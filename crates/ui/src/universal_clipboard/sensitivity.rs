// SPDX-License-Identifier: Apache-2.0
//! Strict secret & protected-input sensitivity detection, redaction, and safe buffer wiping
//! for [`crate::universal_clipboard`].
//!
//! # Explicit Limits of Automatic Heuristic Detection
//!
//! Automatic string heuristics are strictly a **defense-in-depth safety net**, never a
//! complete guarantee:
//! - **False negatives:** Unstructured high-entropy passwords, base64/hex-encoded keys,
//!   custom internal token prefixes, or multi-line secrets without known markers will NOT
//!   be detected automatically unless the originating app explicitly marks the copy as
//!   [`Sensitivity::Secret`] or [`Sensitivity::ProtectedInput`].
//! - **False positives:** Technical documentation, unit test fixtures, or source code
//!   quoting prefixes such as `sk-`, `ghp_`, `Bearer `, `password=`, or `/vault/` will be
//!   treated as excluded secrets and kept ephemeral-only (never recorded in history).
//! - **Safe Rust buffer wiping:** Under `#![forbid(unsafe_code)]`, [`wipe_string_buffer`]
//!   and [`wipe_bytes_buffer`] overwrite backing bytes with `0` and pass the slice through
//!   [`core::hint::black_box`] before deallocation. Allocator copies made elsewhere in a
//!   process or host OS swap are outside the scope of an in-memory `#![no_std]` crate.

use alloc::string::String;
use alloc::vec::Vec;

use super::Sensitivity;

/// Result of classifying a clipboard payload's sensitivity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensitivityAssessment {
    pub sensitivity: Sensitivity,
    pub detected_by_heuristic: bool,
    pub matched_rule: Option<&'static str>,
}

/// Protected origin application names whose copies are unconditionally treated as
/// [`Sensitivity::ProtectedInput`].
const PROTECTED_ORIGINS: &[&str] = &[
    "password_field",
    "vault",
    "vault_unlock",
    "keyring",
    "login_auth",
    "trusted_prompt",
    "sudo_prompt",
];

/// Overwrites all UTF-8 bytes in `buf` with zeroes before clearing and releasing capacity.
///
/// Uses [`core::hint::black_box`] to discourage dead-store elimination without `unsafe`.
pub fn wipe_string_buffer(buf: &mut String) {
    if buf.is_empty() && buf.capacity() == 0 {
        return;
    }
    let mut bytes = core::mem::take(buf).into_bytes();
    wipe_bytes_buffer(&mut bytes);
}

/// Overwrites all bytes in `buf` with zeroes before clearing and releasing capacity.
pub fn wipe_bytes_buffer(buf: &mut Vec<u8>) {
    if buf.is_empty() && buf.capacity() == 0 {
        return;
    }
    buf.fill(0);
    let _ = core::hint::black_box(buf.as_slice());
    buf.clear();
    buf.shrink_to(0);
}

/// Returns `true` when `text` matches any explicit secret, credential, token, or vault marker.
///
/// Designed to exclude marked secrets from compositor `clipboard_history` and universal
/// clipboard persistence while leaving ordinary desktop strings (`"hello"`, `"RusticOS"`,
/// `"entry-5"`, normal prose, and tables) untouched.
pub fn is_excluded_secret_text(text: &str) -> bool {
    detect_secret_marker(text).is_some()
}

/// Classifies the effective [`Sensitivity`] for a clipboard copy given its payload text,
/// `origin_app`, and optional explicit sensitivity tag from the source application.
///
/// Explicit `Secret` and `ProtectedInput` tags are authoritative and can never be downgraded.
/// Protected origins (`password_field`, `vault`, `keyring`, `login_auth`, `trusted_prompt`)
/// always elevate to [`Sensitivity::ProtectedInput`]. Heuristic markers elevate `Normal` or
/// `Confidential` items to [`Sensitivity::Secret`].
pub fn classify_sensitivity(
    text: &str,
    origin_app: &str,
    explicit: Option<Sensitivity>,
) -> SensitivityAssessment {
    if matches!(explicit, Some(Sensitivity::ProtectedInput)) {
        return SensitivityAssessment {
            sensitivity: Sensitivity::ProtectedInput,
            detected_by_heuristic: false,
            matched_rule: Some("explicit_protected_input"),
        };
    }
    if is_protected_origin(origin_app) {
        return SensitivityAssessment {
            sensitivity: Sensitivity::ProtectedInput,
            detected_by_heuristic: false,
            matched_rule: Some("protected_origin_app"),
        };
    }
    if matches!(explicit, Some(Sensitivity::Secret)) {
        return SensitivityAssessment {
            sensitivity: Sensitivity::Secret,
            detected_by_heuristic: false,
            matched_rule: Some("explicit_secret"),
        };
    }
    if let Some(rule) = detect_secret_marker(text) {
        return SensitivityAssessment {
            sensitivity: Sensitivity::Secret,
            detected_by_heuristic: true,
            matched_rule: Some(rule),
        };
    }
    match explicit {
        Some(Sensitivity::Confidential) => SensitivityAssessment {
            sensitivity: Sensitivity::Confidential,
            detected_by_heuristic: false,
            matched_rule: Some("explicit_confidential"),
        },
        _ => SensitivityAssessment {
            sensitivity: Sensitivity::Normal,
            detected_by_heuristic: false,
            matched_rule: None,
        },
    }
}

/// Returns a redacted, length-free placeholder when sensitivity is excluded or `text` matches
/// secret markers; otherwise returns a bounded single-line snippet suitable for audit logs.
pub fn redact_for_audit(text: &str, sensitivity: Sensitivity, max_chars: usize) -> String {
    if sensitivity.is_excluded_secret() || is_excluded_secret_text(text) {
        return String::from("[REDACTED:SECRET]");
    }
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_protected_origin(origin_app: &str) -> bool {
    let trimmed = origin_app.trim();
    if trimmed.is_empty() {
        return false;
    }
    if PROTECTED_ORIGINS
        .iter()
        .any(|&p| trimmed.eq_ignore_ascii_case(p))
    {
        return true;
    }
    contains_path_prefix(trimmed, "/vault")
        || contains_ascii_ci_token(trimmed, "password_field")
        || contains_ascii_ci_token(trimmed, "password-field")
}

/// Detects explicit secret, token, private-key, or vault-path markers in `text`.
fn detect_secret_marker(text: &str) -> Option<&'static str> {
    if text.is_empty() {
        return None;
    }

    // Explicit RusticOS / DLP markers.
    if contains_ascii_ci_boundary(text, "secret:") {
        return Some("marker_secret_prefix");
    }
    if contains_ascii_ci_boundary(text, "private_marker") {
        return Some("marker_private");
    }

    // Protected OS paths.
    if contains_path_prefix(text, "/vault") {
        return Some("path_vault");
    }
    if contains_path_prefix(text, "/etc/shadow") {
        return Some("path_etc_shadow");
    }
    if contains_path_prefix(text, "/etc/keyring") {
        return Some("path_etc_keyring");
    }

    // PEM private key blocks.
    if contains_ascii_ci_raw(text, "-----begin ")
        && (contains_ascii_ci_raw(text, "private key")
            || contains_ascii_ci_raw(text, "openssh")
            || contains_ascii_ci_raw(text, "pgp private"))
    {
        return Some("pem_private_key");
    }

    // Known provider / API token prefixes (bounded to avoid mid-word false positives like "desk-lamp").
    if has_token_prefix_with_payload(text, "sk-", 3, true) {
        return Some("token_sk");
    }
    for (prefix, rule) in [
        ("ghp_", "token_github_pat"),
        ("gho_", "token_github_oauth"),
        ("ghu_", "token_github_user"),
        ("ghs_", "token_github_server"),
        ("ghr_", "token_github_refresh"),
        ("github_pat_", "token_github_fine_grained"),
        ("xoxb-", "token_slack_bot"),
        ("xoxp-", "token_slack_user"),
    ] {
        if has_token_prefix_with_payload(text, prefix, 4, true) {
            return Some(rule);
        }
    }

    // AWS access key IDs (`AKIA` followed by 16 uppercase alphanumeric chars).
    if has_aws_access_key(text) {
        return Some("token_aws_akia");
    }

    // Authorization Bearer token.
    if has_bearer_token(text) {
        return Some("auth_bearer");
    }

    // Key=value credential assignments.
    for (kv, rule) in [
        ("password=", "kv_password"),
        ("passwd=", "kv_passwd"),
        ("passphrase=", "kv_passphrase"),
        ("api_key=", "kv_api_key"),
        ("apikey=", "kv_apikey"),
        ("access_token=", "kv_access_token"),
        ("secret_key=", "kv_secret_key"),
        ("private_key=", "kv_private_key"),
        ("client_secret=", "kv_client_secret"),
    ] {
        if contains_ascii_ci_boundary(text, kv) {
            return Some(rule);
        }
    }

    None
}

fn is_boundary_byte(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_')
}

fn contains_ascii_ci_raw(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    !n.is_empty() && n.len() <= h.len() && h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn contains_ascii_ci_token(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            let left_ok = i == 0 || is_boundary_byte(h[i - 1]);
            let right_idx = i + n.len();
            let right_ok = right_idx == h.len() || is_boundary_byte(h[right_idx]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn contains_ascii_ci_boundary(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) && (i == 0 || is_boundary_byte(h[i - 1])) {
            return true;
        }
    }
    false
}

fn contains_path_prefix(haystack: &str, path: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), path.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            let left_ok = i == 0 || is_boundary_byte(h[i - 1]);
            let end = i + n.len();
            let right_ok = end == h.len() || h[end] == b'/' || is_boundary_byte(h[end]);
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn has_token_prefix_with_payload(
    haystack: &str,
    prefix: &str,
    min_tail: usize,
    case_sensitive: bool,
) -> bool {
    let (h, n) = (haystack.as_bytes(), prefix.as_bytes());
    if n.is_empty() || n.len() + min_tail > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        let matched = if case_sensitive {
            &h[i..i + n.len()] == n
        } else {
            h[i..i + n.len()].eq_ignore_ascii_case(n)
        };
        if !matched {
            continue;
        }
        let left_ok = i == 0 || is_boundary_byte(h[i - 1]);
        if !left_ok {
            continue;
        }
        let tail = &h[i + n.len()..];
        let token_len = tail
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            .count();
        if token_len >= min_tail {
            return true;
        }
    }
    false
}

fn has_bearer_token(haystack: &str) -> bool {
    let h = haystack.as_bytes();
    let needle = b"bearer ";
    if needle.len() + 1 > h.len() {
        return false;
    }
    for i in 0..=(h.len() - needle.len()) {
        if h[i..i + needle.len()].eq_ignore_ascii_case(needle)
            && (i == 0 || is_boundary_byte(h[i - 1]))
        {
            let rest = &h[i + needle.len()..];
            if rest.first().is_some_and(|&b| !b.is_ascii_whitespace()) {
                return true;
            }
        }
    }
    false
}

fn has_aws_access_key(haystack: &str) -> bool {
    let h = haystack.as_bytes();
    if h.len() < 20 {
        return false;
    }
    for i in 0..=(h.len() - 20) {
        if &h[i..i + 4] == b"AKIA"
            && (i == 0 || is_boundary_byte(h[i - 1]))
            && h[i + 4..i + 20]
                .iter()
                .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (i + 20 == h.len() || is_boundary_byte(h[i + 20]))
        {
            return true;
        }
    }
    false
}
