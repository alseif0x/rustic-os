// SPDX-License-Identifier: Apache-2.0
//! `#256` ACL-Enforced Local Faceted, Temporal & Optional Deterministic Semantic Search.
//!
//! Architectural invariants:
//! - Pure `#![no_std]` + `#![forbid(unsafe_code)]`, 100% offline, zero AI/LLM dependencies
//!   (Clean Edition safe).
//! - **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** Every query, autocomplete lookup,
//!   derived summary, suggestion, clarification prompt, and visible count enforces live
//!   [`rustic_agent::CallerAuthView`] scope checks. Restricted or revoked accounts observe zero
//!   leaked titles, snippets, counts, or autocomplete terms.
//! - **`ADR-0005` (Clean Storage Separation):** Strictly user-space in-memory index +
//!   deterministic zero-serde text serialization; zero writes into `RusticFS` metadata sectors.
//! - **`ADR-0007` (Non-Overridable Structural Exclusions):** Hard-excludes `/vault`, `/etc/shadow`,
//!   `/etc/keyring`, protected prompts, credential/secret markers, continuous screenshots, raw
//!   keystrokes, and cloud embeddings.

mod codec;
mod index;

use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::is_coarse_tier_token;
use rustic_rbus::normalize_workspace_path;

pub(crate) use codec::{count_prefix_stem_matches, extract_trigrams_from_tokens, tokenize_text};
pub use codec::{parse_search_store, serialize_search_store};
pub use index::SearchIndex;

/// Versioned schema identifier for persisted search index stores (`#256`).
pub const SEARCH_INDEX_SCHEMA_VERSION: &str = "rustic-context-search-v1";
/// Default memory and serialized write cap for the local search index (256 KiB).
pub const DEFAULT_MAX_INDEX_BYTES: usize = 262_144;
/// Default document count ceiling for bounded local indexing.
pub const DEFAULT_MAX_DOCS: usize = 1024;
/// Default maximum results returned per [`SearchQuery`].
pub const DEFAULT_SEARCH_LIMIT: usize = 20;
/// Hard ceiling on hits returned by a single [`SearchQuery`].
pub const MAX_SEARCH_LIMIT: usize = 100;
/// Maximum excerpt bytes retained per [`IndexedDocument`].
pub const MAX_EXCERPT_BYTES: usize = 384;
/// Maximum title bytes retained per [`IndexedDocument`].
pub const MAX_TITLE_BYTES: usize = 160;
/// Structural guarantee: continuous screenshots are never captured or indexed.
pub const CONTINUOUS_SCREENSHOTS_ALLOWED: bool = false;
/// Structural guarantee: raw keystrokes are never captured or indexed.
pub const RAW_KEYSTROKES_ALLOWED: bool = false;
/// Structural guarantee: cloud embeddings are never computed or transmitted.
pub const CLOUD_EMBEDDINGS_ALLOWED: bool = false;

pub(crate) const DOC_OVERHEAD_BYTES: usize = 128;
pub(crate) const MAX_TOKENS_PER_DOC: usize = 128;
pub(crate) const MAX_NGRAMS_PER_DOC: usize = 256;
pub(crate) const SEMANTIC_SCORE_THRESHOLD: u32 = 120;

/// Verified test outcome associated with an [`IndexedDocument`] revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TestStatus {
    Unverified,
    VerifiedPass,
    VerifiedFail,
    HistoricalStale,
}

impl TestStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::VerifiedPass => "verified_pass",
            Self::VerifiedFail => "verified_fail",
            Self::HistoricalStale => "historical_stale",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "unverified" | "unknown" | "" => Some(Self::Unverified),
            "verified_pass" | "verified" | "pass" | "passed" | "passing" => {
                Some(Self::VerifiedPass)
            }
            "verified_fail" | "fail" | "failed" | "failing" => Some(Self::VerifiedFail),
            "historical_stale" | "stale" => Some(Self::HistoricalStale),
            _ => None,
        }
    }

    pub const fn is_verified_pass(self) -> bool {
        matches!(self, Self::VerifiedPass)
    }
}

/// Reason why background indexing is currently paused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PauseReason {
    UserRequested,
    LowBattery,
    InputContention,
}

impl PauseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserRequested => "user_requested",
            Self::LowBattery => "low_battery",
            Self::InputContention => "input_contention",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user_requested" | "user" | "manual" => Some(Self::UserRequested),
            "low_battery" | "battery" | "power" => Some(Self::LowBattery),
            "input_contention" | "input" | "interactive" => Some(Self::InputContention),
            _ => None,
        }
    }

    pub const fn is_power_or_input(self) -> bool {
        matches!(self, Self::LowBattery | Self::InputContention)
    }
}

/// Explicit distinction between exact confirmed facet/token hits and optional semantic suggestions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SearchResultKind {
    ConfirmedExact,
    SuggestedSemantic,
}

impl SearchResultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedExact => "confirmed_exact",
            Self::SuggestedSemantic => "suggested_semantic",
        }
    }
}

/// Why a query requested user disambiguation before acting on results.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClarificationReason {
    AmbiguousDateHint,
    DuplicateTitlesAcrossProjects,
    AmbiguousDateAndDuplicateTitles,
}

impl ClarificationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmbiguousDateHint => "ambiguous_date_hint",
            Self::DuplicateTitlesAcrossProjects => "duplicate_titles_across_projects",
            Self::AmbiguousDateAndDuplicateTitles => "ambiguous_date_and_duplicate_titles",
        }
    }
}

/// User-configured time interval excluded from indexing and search (`[start_secs, end_secs]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExcludedTimeWindow {
    pub start_secs: u64,
    pub end_secs: u64,
}

impl ExcludedTimeWindow {
    pub const fn contains(self, ts_secs: u64) -> bool {
        ts_secs >= self.start_secs && ts_secs <= self.end_secs
    }
}

/// Resource bounds and user-configurable exclusion rules for [`SearchIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchConfig {
    pub max_index_bytes: usize,
    pub max_docs: usize,
    pub excluded_folders: Vec<String>,
    pub excluded_apps: Vec<String>,
    pub excluded_time_windows: Vec<ExcludedTimeWindow>,
    pub synthetic_secret_markers: Vec<String>,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_docs: DEFAULT_MAX_DOCS,
            excluded_folders: Vec::new(),
            excluded_apps: Vec::new(),
            excluded_time_windows: Vec::new(),
            synthetic_secret_markers: Vec::new(),
        }
    }
}

impl SearchConfig {
    /// Validates caps and normalizes exclusion folders fail-closed.
    pub fn validated(&self) -> Result<Self, SearchError> {
        if self.max_index_bytes == 0 || self.max_docs == 0 {
            return Err(SearchError::InvalidInput);
        }
        let mut folders = Vec::with_capacity(self.excluded_folders.len());
        for raw in &self.excluded_folders {
            if is_coarse_tier_token(raw) {
                return Err(SearchError::CoarseTierForbidden);
            }
            let norm = normalize_workspace_path(raw).map_err(|_| SearchError::InvalidInput)?;
            if !folders.iter().any(|existing| existing == &norm) {
                folders.push(norm);
            }
        }
        let mut apps = Vec::with_capacity(self.excluded_apps.len());
        for raw in &self.excluded_apps {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(SearchError::InvalidInput);
            }
            let lower = trimmed.to_ascii_lowercase();
            if !apps.iter().any(|existing| existing == &lower) {
                apps.push(lower);
            }
        }
        for win in &self.excluded_time_windows {
            if win.start_secs > win.end_secs {
                return Err(SearchError::InvalidTimeRange);
            }
        }
        let mut markers = Vec::with_capacity(self.synthetic_secret_markers.len());
        for m in &self.synthetic_secret_markers {
            if m.is_empty() || m.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(SearchError::InvalidInput);
            }
            if !markers.iter().any(|existing| existing == m) {
                markers.push(m.clone());
            }
        }
        Ok(Self {
            max_index_bytes: self.max_index_bytes,
            max_docs: self.max_docs,
            excluded_folders: folders,
            excluded_apps: apps,
            excluded_time_windows: self.excluded_time_windows.clone(),
            synthetic_secret_markers: markers,
        })
    }
}

/// Canonical indexed document entry stored in the local faceted search index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedDocument {
    pub doc_id: String,
    pub space_id: String,
    pub project_id: String,
    pub app_id: String,
    pub path: String,
    pub title: String,
    pub revision: String,
    pub verified_test_status: TestStatus,
    pub timestamp_secs: u64,
    pub tz_offset_mins: i16,
    pub excerpt_text: String,
    pub terms: Vec<String>,
    pub provenance_ref: String,
}

/// Faceted, temporal, and optional deterministic local semantic query parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchQuery {
    pub text: Option<String>,
    pub app_id: Option<String>,
    pub project_id: Option<String>,
    pub revision: Option<String>,
    pub verified_only: bool,
    pub time_start_secs: Option<u64>,
    pub time_end_secs: Option<u64>,
    pub ambiguous_date_hint: Option<String>,
    pub enable_local_semantic_ranking: bool,
    pub limit: usize,
}

impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            text: None,
            app_id: None,
            project_id: None,
            revision: None,
            verified_only: false,
            time_start_secs: None,
            time_end_secs: None,
            ambiguous_date_hint: None,
            enable_local_semantic_ranking: false,
            limit: DEFAULT_SEARCH_LIMIT,
        }
    }
}

/// Single ACL-authorized search hit carrying provenance, revision, and match explanation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub doc_id: String,
    pub project_id: String,
    pub app_id: String,
    pub title: String,
    pub result_kind: SearchResultKind,
    pub provenance_ref: String,
    pub revision: String,
    pub verified_test_status: TestStatus,
    pub timestamp_secs: u64,
    pub tz_offset_mins: i16,
    pub matching_excerpt: String,
    pub match_reason: String,
    pub source_path: String,
    pub score: u32,
}

/// Disambiguation prompt generated strictly from authorized visible matches and date hints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchClarification {
    pub reason: ClarificationReason,
    pub prompt: String,
    pub candidate_projects: Vec<String>,
}

/// Result envelope returned by [`SearchIndex::query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResponse {
    pub hits: Vec<SearchHit>,
    pub visible_match_count: usize,
    pub clarification_needed: Option<SearchClarification>,
    pub work_units: u64,
    pub semantic_ranking_used: bool,
}

/// Derived per-document summary scrubbed immediately on `forget_item` or `revoke_source`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedSummary {
    pub doc_id: String,
    pub title: String,
    pub revision: String,
    pub summary_text: String,
    pub keywords: Vec<String>,
}

/// Cached search suggestion tied to a concrete source document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchSuggestion {
    pub doc_id: String,
    pub label: String,
    pub source_path: String,
}

/// Immediate scrubbing metrics returned by [`SearchIndex::revoke_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RevocationReport {
    pub removed_docs: usize,
    pub scrubbed_summaries: usize,
    pub scrubbed_suggestions: usize,
    pub scrubbed_autocomplete_entries: usize,
}

/// Built-in telemetry for comparing keyword vs local semantic ranking and resource budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SearchMetrics {
    pub keyword_hits: u64,
    pub semantic_hits: u64,
    pub index_bytes: usize,
    pub doc_count: usize,
    pub avg_work_units: u64,
    pub total_queries: u64,
    pub total_work_units: u64,
    pub paused_for_power_or_input: bool,
    pub paused_skips: u64,
}

/// Fail-closed static errors for search indexing, queries, and serialization.
///
/// Messages intentionally never echo restricted paths, document titles, or hidden counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SearchError {
    InvalidInput,
    CoarseTierForbidden,
    HardExcludedPath,
    SensitiveMarkerRejected,
    ForbiddenCaptureSource,
    UserExcluded,
    SourceRevoked,
    ItemForgotten,
    IndexingPaused,
    QuotaExceeded,
    InvalidTimeRange,
    ParseError,
    BadSchemaVersion,
}

impl SearchError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "search_invalid_input",
            Self::CoarseTierForbidden => "search_coarse_tier_forbidden",
            Self::HardExcludedPath => "search_hard_excluded_path",
            Self::SensitiveMarkerRejected => "search_sensitive_marker_rejected",
            Self::ForbiddenCaptureSource => "search_forbidden_capture_source",
            Self::UserExcluded => "search_user_excluded",
            Self::SourceRevoked => "search_source_revoked",
            Self::ItemForgotten => "search_item_forgotten",
            Self::IndexingPaused => "search_indexing_paused",
            Self::QuotaExceeded => "search_quota_exceeded",
            Self::InvalidTimeRange => "search_invalid_time_range",
            Self::ParseError => "search_parse_error",
            Self::BadSchemaVersion => "search_bad_schema_version",
        }
    }

    pub const fn opaque_message(self) -> &'static str {
        match self {
            Self::InvalidInput => "Search document or query input is invalid.",
            Self::CoarseTierForbidden => "Coarse permission tier identifiers are forbidden.",
            Self::HardExcludedPath => "Protected vault or system secret path is hard-excluded.",
            Self::SensitiveMarkerRejected => {
                "Content rejected because a credential or secret marker was detected."
            }
            Self::ForbiddenCaptureSource => {
                "Continuous screenshots, raw keystrokes, and cloud embeddings are forbidden."
            }
            Self::UserExcluded => "Document matches a user-configured exclusion rule.",
            Self::SourceRevoked => "Source scope has been revoked from indexing.",
            Self::ItemForgotten => "Document identifier was explicitly forgotten.",
            Self::IndexingPaused => "Background indexing is currently paused.",
            Self::QuotaExceeded => "Search index document or byte budget exceeded.",
            Self::InvalidTimeRange => "Time range start exceeds end.",
            Self::ParseError => "Serialized search store is malformed.",
            Self::BadSchemaVersion => "Unsupported search store schema version.",
        }
    }
}
