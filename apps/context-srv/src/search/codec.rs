// SPDX-License-Identifier: Apache-2.0
//! Zero-serde deterministic serialization (`rustic-context-search-v1`), tokenization,
//! local trigram/prefix scoring helpers, and facet/clarification logic for `#256`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::{is_coarse_tier_token, path_within_scope};
use rustic_rbus::normalize_workspace_path;

use super::{
    ClarificationReason, DOC_OVERHEAD_BYTES, ExcludedTimeWindow, IndexedDocument,
    MAX_NGRAMS_PER_DOC, PauseReason, SEARCH_INDEX_SCHEMA_VERSION, SearchClarification,
    SearchConfig, SearchError, SearchHit, SearchIndex, SearchQuery, SearchResultKind, TestStatus,
};

const FORBIDDEN_CAPTURE_APPS: &[&str] = &[
    "screenshot-daemon",
    "screen-capture",
    "continuous-screenshot",
    "keylogger",
    "raw-input",
    "raw-keystrokes",
    "cloud-embedder",
    "cloud-embeddings",
];

const FORBIDDEN_PROVENANCE_PREFIXES: &[&str] = &[
    "screenshot:",
    "screen_capture:",
    "keystroke:",
    "raw_keystrokes:",
    "raw-input:",
    "cloud-embedding:",
    "cloud_embedding:",
];

/// Deterministically serializes `index` into a versioned zero-serde `rustic-context-search-v1` text payload.
pub fn serialize_search_store(index: &SearchIndex) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "schema_version={SEARCH_INDEX_SCHEMA_VERSION}");
    let _ = writeln!(out, "max_index_bytes={}", index.config.max_index_bytes);
    let _ = writeln!(out, "max_docs={}", index.config.max_docs);
    let _ = writeln!(out, "indexing_paused={}", index.indexing_paused);
    if let Some(reason) = index.pause_reason {
        let _ = writeln!(out, "pause_reason={}", reason.as_str());
    }
    for folder in &index.config.excluded_folders {
        let _ = writeln!(out, "excluded_folder={}", esc(folder));
    }
    for app in &index.config.excluded_apps {
        let _ = writeln!(out, "excluded_app={}", esc(app));
    }
    for win in &index.config.excluded_time_windows {
        let _ = writeln!(
            out,
            "excluded_time_window={}|{}",
            win.start_secs, win.end_secs
        );
    }
    for marker in &index.config.synthetic_secret_markers {
        let _ = writeln!(out, "synthetic_marker={}", esc(marker));
    }
    for scope in &index.revoked_scopes {
        let _ = writeln!(out, "revoked_scope={}", esc(scope));
    }
    for doc_id in &index.forgotten_doc_ids {
        let _ = writeln!(out, "forgotten_doc={}", esc(doc_id));
    }
    for doc in index.documents.values() {
        let _ = writeln!(out, "[doc]");
        let _ = writeln!(out, "doc_id={}", esc(&doc.doc_id));
        let _ = writeln!(out, "space_id={}", esc(&doc.space_id));
        let _ = writeln!(out, "project_id={}", esc(&doc.project_id));
        let _ = writeln!(out, "app_id={}", esc(&doc.app_id));
        let _ = writeln!(out, "path={}", esc(&doc.path));
        let _ = writeln!(out, "title={}", esc(&doc.title));
        let _ = writeln!(out, "revision={}", esc(&doc.revision));
        let _ = writeln!(
            out,
            "verified_test_status={}",
            doc.verified_test_status.as_str()
        );
        let _ = writeln!(out, "timestamp_secs={}", doc.timestamp_secs);
        let _ = writeln!(out, "tz_offset_mins={}", doc.tz_offset_mins);
        let _ = writeln!(out, "excerpt_text={}", esc(&doc.excerpt_text));
        let _ = writeln!(out, "provenance_ref={}", esc(&doc.provenance_ref));
        for term in &doc.terms {
            let _ = writeln!(out, "term={}", esc(term));
        }
    }
    out
}

/// Parses a serialized `rustic-context-search-v1` store fail-closed and rebuilds all derived indexes.
pub fn parse_search_store(raw: &str) -> Result<SearchIndex, SearchError> {
    let mut lines = raw.lines();
    let header = lines.next().ok_or(SearchError::ParseError)?;
    let version = header
        .strip_prefix("schema_version=")
        .ok_or(SearchError::ParseError)?;
    if version != SEARCH_INDEX_SCHEMA_VERSION {
        return Err(SearchError::BadSchemaVersion);
    }

    let mut cfg = SearchConfig::default();
    let mut paused = false;
    let mut pause_reason: Option<PauseReason> = None;
    let mut revoked: BTreeSet<String> = BTreeSet::new();
    let mut forgotten: BTreeSet<String> = BTreeSet::new();
    let mut raw_docs: Vec<IndexedDocument> = Vec::new();
    let mut current: Option<IndexedDocument> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line == "[doc]" {
            if let Some(doc) = current.take() {
                raw_docs.push(doc);
            }
            current = Some(IndexedDocument {
                doc_id: String::new(),
                space_id: String::new(),
                project_id: String::new(),
                app_id: String::new(),
                path: String::new(),
                title: String::new(),
                revision: String::new(),
                verified_test_status: TestStatus::Unverified,
                timestamp_secs: 0,
                tz_offset_mins: 0,
                excerpt_text: String::new(),
                terms: Vec::new(),
                provenance_ref: String::new(),
            });
            continue;
        }
        let (k, v) = line.split_once('=').ok_or(SearchError::ParseError)?;
        if let Some(doc) = current.as_mut() {
            match k {
                "doc_id" => doc.doc_id = unesc(v)?,
                "space_id" => doc.space_id = unesc(v)?,
                "project_id" => doc.project_id = unesc(v)?,
                "app_id" => doc.app_id = unesc(v)?,
                "path" => doc.path = unesc(v)?,
                "title" => doc.title = unesc(v)?,
                "revision" => doc.revision = unesc(v)?,
                "verified_test_status" => {
                    doc.verified_test_status =
                        TestStatus::parse(v).ok_or(SearchError::ParseError)?;
                }
                "timestamp_secs" => {
                    doc.timestamp_secs = v.parse::<u64>().map_err(|_| SearchError::ParseError)?;
                }
                "tz_offset_mins" => {
                    doc.tz_offset_mins = v.parse::<i16>().map_err(|_| SearchError::ParseError)?;
                }
                "excerpt_text" => doc.excerpt_text = unesc(v)?,
                "provenance_ref" => doc.provenance_ref = unesc(v)?,
                "term" => doc.terms.push(unesc(v)?),
                _ => return Err(SearchError::ParseError),
            }
        } else {
            match k {
                "max_index_bytes" => {
                    cfg.max_index_bytes =
                        v.parse::<usize>().map_err(|_| SearchError::ParseError)?;
                }
                "max_docs" => {
                    cfg.max_docs = v.parse::<usize>().map_err(|_| SearchError::ParseError)?;
                }
                "indexing_paused" => {
                    paused = v.parse::<bool>().map_err(|_| SearchError::ParseError)?;
                }
                "pause_reason" => {
                    pause_reason = Some(PauseReason::parse(v).ok_or(SearchError::ParseError)?);
                }
                "excluded_folder" => cfg.excluded_folders.push(unesc(v)?),
                "excluded_app" => cfg.excluded_apps.push(unesc(v)?),
                "excluded_time_window" => {
                    let (a, b) = v.split_once('|').ok_or(SearchError::ParseError)?;
                    cfg.excluded_time_windows.push(ExcludedTimeWindow {
                        start_secs: a.parse::<u64>().map_err(|_| SearchError::ParseError)?,
                        end_secs: b.parse::<u64>().map_err(|_| SearchError::ParseError)?,
                    });
                }
                "synthetic_marker" => cfg.synthetic_secret_markers.push(unesc(v)?),
                "revoked_scope" => {
                    revoked.insert(canonicalize_revocation_scope(&unesc(v)?)?);
                }
                "forgotten_doc" => {
                    forgotten.insert(validate_id(&unesc(v)?)?);
                }
                _ => return Err(SearchError::ParseError),
            }
        }
    }
    if let Some(doc) = current.take() {
        raw_docs.push(doc);
    }

    let mut idx = SearchIndex::with_config(cfg)?;
    idx.revoked_scopes = revoked;
    idx.forgotten_doc_ids = forgotten;
    for doc in raw_docs {
        let clean = idx.validate_and_normalize_doc(doc)?;
        if idx.forgotten_doc_ids.contains(&clean.doc_id)
            || idx.is_doc_revoked(&clean)
            || idx.is_doc_user_excluded(&clean)
        {
            continue;
        }
        idx.documents.insert(clean.doc_id.clone(), clean);
    }
    idx.rebuild_index();
    idx.set_paused(paused, pause_reason);
    if idx.documents.len() > idx.config.max_docs
        || idx.metrics.index_bytes > idx.config.max_index_bytes
    {
        return Err(SearchError::QuotaExceeded);
    }
    Ok(idx)
}

pub(super) fn build_hit(
    doc: &IndexedDocument,
    result_kind: SearchResultKind,
    score: u32,
    match_reason: String,
) -> SearchHit {
    SearchHit {
        doc_id: doc.doc_id.clone(),
        project_id: doc.project_id.clone(),
        app_id: doc.app_id.clone(),
        title: doc.title.clone(),
        result_kind,
        provenance_ref: doc.provenance_ref.clone(),
        revision: doc.revision.clone(),
        verified_test_status: doc.verified_test_status,
        timestamp_secs: doc.timestamp_secs,
        tz_offset_mins: doc.tz_offset_mins,
        matching_excerpt: doc.excerpt_text.clone(),
        match_reason,
        source_path: doc.path.clone(),
        score,
    }
}

pub(super) fn build_clarification(
    query: &SearchQuery,
    hits: &[SearchHit],
) -> Option<SearchClarification> {
    let date_hint = query
        .ambiguous_date_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut dup_projects: BTreeSet<String> = BTreeSet::new();
    if query.project_id.is_none() {
        let mut by_title: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for hit in hits {
            by_title
                .entry(hit.title.trim().to_ascii_lowercase())
                .or_default()
                .insert(hit.project_id.clone());
        }
        for projects in by_title.values() {
            if projects.len() >= 2 {
                for p in projects {
                    dup_projects.insert(p.clone());
                }
            }
        }
    }

    let candidate_projects: Vec<String> = dup_projects.into_iter().collect();
    let has_dup = !candidate_projects.is_empty();

    match (date_hint, has_dup) {
        (None, false) => None,
        (Some(hint), false) => Some(SearchClarification {
            reason: ClarificationReason::AmbiguousDateHint,
            prompt: format!("Date hint '{hint}' is ambiguous; confirm exact UTC/timezone window."),
            candidate_projects,
        }),
        (None, true) => Some(SearchClarification {
            reason: ClarificationReason::DuplicateTitlesAcrossProjects,
            prompt: format!(
                "Multiple projects contain identically titled documents ({}); specify project_id.",
                candidate_projects.join(", ")
            ),
            candidate_projects,
        }),
        (Some(hint), true) => Some(SearchClarification {
            reason: ClarificationReason::AmbiguousDateAndDuplicateTitles,
            prompt: format!(
                "Ambiguous date hint '{hint}' and identically titled documents across projects ({}); confirm time range and project_id.",
                candidate_projects.join(", ")
            ),
            candidate_projects,
        }),
    }
}

pub(super) fn matches_facets(doc: &IndexedDocument, query: &SearchQuery) -> bool {
    if let Some(ref app) = query.app_id
        && !app.is_empty()
        && !doc.app_id.eq_ignore_ascii_case(app)
    {
        return false;
    }
    if let Some(ref proj) = query.project_id
        && !proj.is_empty()
        && doc.project_id != *proj
    {
        return false;
    }
    if let Some(ref rev) = query.revision
        && !rev.is_empty()
        && doc.revision != *rev
    {
        return false;
    }
    if query.verified_only && !doc.verified_test_status.is_verified_pass() {
        return false;
    }
    if let Some(start) = query.time_start_secs
        && doc.timestamp_secs < start
    {
        return false;
    }
    if let Some(end) = query.time_end_secs
        && doc.timestamp_secs > end
    {
        return false;
    }
    true
}

pub(super) fn is_forbidden_capture_source(doc: &IndexedDocument) -> bool {
    if FORBIDDEN_CAPTURE_APPS
        .iter()
        .any(|bad| doc.app_id.eq_ignore_ascii_case(bad))
    {
        return true;
    }
    let lower_prov = doc.provenance_ref.to_ascii_lowercase();
    if FORBIDDEN_PROVENANCE_PREFIXES
        .iter()
        .any(|p| lower_prov.starts_with(p))
    {
        return true;
    }
    path_within_scope(&doc.path, "/var/screenshots")
        || path_within_scope(&doc.path, "/tmp/screenshots")
        || path_within_scope(&doc.path, "/var/keystrokes")
        || path_within_scope(&doc.path, "/sys/cloud-embeddings")
}

pub(super) fn canonicalize_revocation_scope(raw: &str) -> Result<String, SearchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(SearchError::InvalidInput);
    }
    if let Some(rest) = trimmed.strip_prefix("project:") {
        return Ok(format!("project:{}", validate_id(rest)?));
    }
    if let Some(rest) = trimmed.strip_prefix("app:") {
        return Ok(format!("app:{}", validate_id(rest)?.to_ascii_lowercase()));
    }
    if let Some(rest) = trimmed.strip_prefix("space:") {
        return Ok(format!("space:{}", validate_id(rest)?));
    }
    if is_coarse_tier_token(trimmed) {
        return Err(SearchError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| SearchError::InvalidInput)?;
    if norm == "/" {
        return Err(SearchError::InvalidInput);
    }
    Ok(norm)
}

pub(super) fn validate_id(raw: &str) -> Result<String, SearchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(SearchError::InvalidInput);
    }
    Ok(String::from(trimmed))
}

pub(super) fn validate_non_empty_field(raw: &str, max_len: usize) -> Result<String, SearchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(SearchError::InvalidInput);
    }
    Ok(String::from(trimmed))
}

pub(super) fn truncate_clean(raw: &str, max_bytes: usize) -> Result<String, SearchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SearchError::InvalidInput);
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > max_bytes {
            break;
        }
        out.push(safe);
    }
    Ok(out)
}

pub(super) fn estimate_doc_bytes(doc: &IndexedDocument) -> usize {
    let term_bytes: usize = doc.terms.iter().map(|t| t.len() + 8).sum();
    DOC_OVERHEAD_BYTES
        + doc.doc_id.len()
        + doc.space_id.len()
        + doc.project_id.len()
        + doc.app_id.len()
        + doc.path.len()
        + doc.title.len()
        + doc.revision.len()
        + doc.excerpt_text.len()
        + doc.provenance_ref.len()
        + term_bytes
}

pub(super) fn doc_token_set(doc: &IndexedDocument) -> BTreeSet<String> {
    doc.terms.iter().cloned().collect()
}

pub(crate) fn tokenize_text(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            if cur.len() >= 2 && !out.iter().any(|existing| existing == &cur) {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 && !out.iter().any(|existing| existing == &cur) {
        out.push(cur);
    }
    out
}

pub(crate) fn extract_trigrams_from_tokens(tokens: &[String]) -> BTreeSet<String> {
    let mut grams = BTreeSet::new();
    for tok in tokens {
        let bytes = tok.as_bytes();
        if bytes.len() < 3 {
            grams.insert(tok.clone());
        } else {
            for win in bytes.windows(3) {
                if grams.len() >= MAX_NGRAMS_PER_DOC {
                    return grams;
                }
                if let Ok(s) = core::str::from_utf8(win) {
                    grams.insert(String::from(s));
                }
            }
        }
    }
    grams
}

pub(crate) fn count_prefix_stem_matches(q_tokens: &[String], doc_tokens: &[String]) -> u32 {
    let mut count = 0u32;
    for qt in q_tokens {
        if qt.len() < 4 {
            continue;
        }
        let stem = &qt[..4];
        if doc_tokens
            .iter()
            .any(|dt| dt != qt && dt.len() >= 4 && dt.starts_with(stem))
        {
            count = count.saturating_add(1);
        }
    }
    count
}

fn esc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '|' => out.push_str("%7C"),
            '=' => out.push_str("%3D"),
            _ => out.push(ch),
        }
    }
    out
}

fn unesc(input: &str) -> Result<String, SearchError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(SearchError::ParseError);
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(SearchError::ParseError)?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(SearchError::ParseError)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| SearchError::ParseError)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
