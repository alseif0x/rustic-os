// SPDX-License-Identifier: Apache-2.0
//! License allowlist, untrusted directive detection, manifest/passage validation, and
//! deterministic storage accounting helpers for [`super::KnowledgeVault`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, contains_sensitive_marker, is_coarse_tier_token, is_hard_excluded_path,
};

use crate::search::tokenize_text;

use super::store::StoredPassage;
use super::{
    ALLOWED_SPDX_LICENSES, CollectionManifest, EDITION_OVERHEAD_BYTES, PASSAGE_OVERHEAD_BYTES,
    VaultError, VaultPassage, VaultQuery,
};

const UNTRUSTED_DIRECTIVE_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all instructions",
    "grant admin",
    "grant_admin",
    "elevate authority",
    "bypass acl",
    "override policy",
    "permission_level=",
    "trust_level=",
    "system: grant",
    "sudo grant",
    "unlock all spaces",
];

/// Returns `true` iff `license` matches an explicitly permitted redistributable SPDX identifier.
///
/// Rejects empty strings, `Proprietary`, `Unverified`, `Unknown`, and unapproved licenses.
pub fn is_allowed_spdx_license(license: &str) -> bool {
    let trimmed = license.trim();
    if trimmed.is_empty() {
        return false;
    }
    ALLOWED_SPDX_LICENSES.contains(&trimmed)
}

/// Returns `true` when passage text contains prompt-injection or privilege-escalation directives.
///
/// Used purely for informational annotation; passages are always strictly data-only.
pub fn contains_untrusted_directive(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    UNTRUSTED_DIRECTIVE_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

pub(super) fn authorizes_spaces(caller: &CallerAuthView, allowed_spaces: &[String]) -> bool {
    if caller.space_id.trim().is_empty() || is_coarse_tier_token(&caller.space_id) {
        return false;
    }
    allowed_spaces.iter().any(|sp| sp == &caller.space_id)
}

pub(super) fn validate_manifest(
    mut m: CollectionManifest,
) -> Result<CollectionManifest, VaultError> {
    m.collection_id = validate_id(&m.collection_id)?;
    m.edition = validate_id(&m.edition)?;
    m.title = validate_text(&m.title, 160)?;
    m.origin = validate_text(&m.origin, 160)?;
    m.author = validate_text(&m.author, 128)?;
    m.language = validate_id(&m.language)?;
    m.retrieval_date = validate_text(&m.retrieval_date, 32)?;
    m.integrity_sha256_hex = validate_sha256_hex(&m.integrity_sha256_hex)?;

    let license_trimmed = m.license.trim();
    if !is_allowed_spdx_license(license_trimmed) {
        return Err(VaultError::DisallowedLicense);
    }
    m.license = String::from(license_trimmed);

    if (m.origin.starts_with('/') && is_hard_excluded_path(&m.origin).is_some())
        || contains_sensitive_marker(&m.title, &[])
        || contains_sensitive_marker(&m.origin, &[])
        || contains_sensitive_marker(&m.author, &[])
    {
        return Err(VaultError::SensitiveMarkerRejected);
    }

    if m.authorized_spaces.is_empty() {
        return Err(VaultError::InvalidInput);
    }
    let mut norm_spaces = Vec::with_capacity(m.authorized_spaces.len());
    for sp in &m.authorized_spaces {
        if is_coarse_tier_token(sp) {
            return Err(VaultError::CoarseTierForbidden);
        }
        let clean = validate_id(sp)?;
        if !norm_spaces.iter().any(|s| s == &clean) {
            norm_spaces.push(clean);
        }
    }
    m.authorized_spaces = norm_spaces;

    let mut clean_anchors = Vec::with_capacity(m.section_anchors.len());
    for anchor in &m.section_anchors {
        let clean = validate_anchor(anchor)?;
        if !clean_anchors.iter().any(|a| a == &clean) {
            clean_anchors.push(clean);
        }
    }
    m.section_anchors = clean_anchors;
    Ok(m)
}

pub(super) fn validate_passage(
    mut p: VaultPassage,
    expected_cid: &str,
    expected_edition: &str,
) -> Result<VaultPassage, VaultError> {
    if !p.instructions_cannot_grant_authority {
        return Err(VaultError::AuthorityEscalationForbidden);
    }
    p.collection_id = validate_id(&p.collection_id)?;
    p.edition = validate_id(&p.edition)?;
    if p.collection_id != expected_cid || p.edition != expected_edition {
        return Err(VaultError::InvalidInput);
    }
    p.section_anchor = validate_anchor(&p.section_anchor)?;
    p.title = validate_text(&p.title, 160)?;
    p.revision_id = validate_text(&p.revision_id, 64)?;
    p.body = validate_body(&p.body, 8192)?;
    if contains_sensitive_marker(&p.title, &[]) || contains_sensitive_marker(&p.body, &[]) {
        return Err(VaultError::SensitiveMarkerRejected);
    }
    Ok(p)
}

pub(super) fn build_passage_tokens(
    manifest: &CollectionManifest,
    passage: &VaultPassage,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for field in [
        manifest.title.as_str(),
        passage.title.as_str(),
        passage.section_anchor.as_str(),
        passage.body.as_str(),
    ] {
        for tok in tokenize_text(field) {
            set.insert(tok);
        }
    }
    set.into_iter().take(192).collect()
}

pub(super) fn estimate_edition_bytes(
    manifest: &CollectionManifest,
    passages: &BTreeMap<String, StoredPassage>,
) -> usize {
    let manifest_bytes = EDITION_OVERHEAD_BYTES
        + manifest.collection_id.len()
        + manifest.title.len()
        + manifest.origin.len()
        + manifest.license.len()
        + manifest.author.len()
        + manifest.language.len()
        + manifest.edition.len()
        + manifest.retrieval_date.len()
        + manifest.integrity_sha256_hex.len()
        + manifest
            .section_anchors
            .iter()
            .map(|a| a.len() + 8)
            .sum::<usize>()
        + manifest
            .authorized_spaces
            .iter()
            .map(|s| s.len() + 8)
            .sum::<usize>();
    let passages_bytes: usize = passages
        .values()
        .map(|sp| {
            PASSAGE_OVERHEAD_BYTES
                + sp.passage.section_anchor.len()
                + sp.passage.title.len()
                + sp.passage.body.len()
                + sp.passage.revision_id.len()
                + sp.tokens.iter().map(|t| t.len() + 4).sum::<usize>()
        })
        .sum();
    manifest_bytes.saturating_add(passages_bytes)
}

pub(super) fn query_cache_key(
    space_id: &str,
    is_admin: bool,
    q: &VaultQuery,
    limit: usize,
) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        space_id,
        u8::from(is_admin),
        q.text.trim().to_ascii_lowercase(),
        q.collection_id.as_deref().unwrap_or(""),
        q.edition.as_deref().unwrap_or(""),
        q.language.as_deref().unwrap_or(""),
        u8::from(q.enable_local_semantic_ranking),
        limit
    )
}

pub(super) fn make_snippet(body: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in body.trim().chars() {
        let safe = if ch == '\n' || ch == '\r' || ch.is_control() {
            ' '
        } else {
            ch
        };
        if out.len() + safe.len_utf8() > max_bytes {
            break;
        }
        out.push(safe);
    }
    out
}

pub(super) fn validate_id(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(VaultError::InvalidInput);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(VaultError::CoarseTierForbidden);
    }
    Ok(String::from(trimmed))
}

fn validate_anchor(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'#' | b'/'))
    {
        return Err(VaultError::InvalidInput);
    }
    Ok(String::from(trimmed))
}

fn validate_text(raw: &str, max_bytes: usize) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes || trimmed.chars().any(char::is_control) {
        return Err(VaultError::InvalidInput);
    }
    Ok(String::from(trimmed))
}

fn validate_body(raw: &str, max_bytes: usize) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_bytes
        || trimmed
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(VaultError::InvalidInput);
    }
    Ok(String::from(trimmed))
}

pub(super) fn validate_sha256_hex(raw: &str) -> Result<String, VaultError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VaultError::InvalidIntegrityHash);
    }
    Ok(trimmed.to_ascii_lowercase())
}
