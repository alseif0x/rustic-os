// SPDX-License-Identifier: Apache-2.0
//! Core [`SearchIndex`] implementation for `#256` ACL-enforced faceted, temporal, and optional
//! deterministic local semantic search.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, contains_sensitive_marker, is_coarse_tier_token, is_hard_excluded_path,
    path_within_scope,
};
use rustic_rbus::normalize_workspace_path;

use super::codec::{
    build_clarification, build_hit, canonicalize_revocation_scope, count_prefix_stem_matches,
    doc_token_set, estimate_doc_bytes, extract_trigrams_from_tokens, is_forbidden_capture_source,
    matches_facets, tokenize_text, truncate_clean, validate_id, validate_non_empty_field,
};
use super::{
    DEFAULT_SEARCH_LIMIT, DerivedSummary, ExcludedTimeWindow, IndexedDocument, MAX_EXCERPT_BYTES,
    MAX_SEARCH_LIMIT, MAX_TITLE_BYTES, MAX_TOKENS_PER_DOC, PauseReason, RevocationReport,
    SEMANTIC_SCORE_THRESHOLD, SearchConfig, SearchError, SearchHit, SearchMetrics, SearchQuery,
    SearchResponse, SearchResultKind, SearchSuggestion,
};

/// Deterministic offline ACL-enforced faceted & temporal search index (`#256`).
#[derive(Clone, Debug)]
pub struct SearchIndex {
    pub(super) config: SearchConfig,
    pub(super) documents: BTreeMap<String, IndexedDocument>,
    inverted_terms: BTreeMap<String, BTreeSet<String>>,
    ngram_index: BTreeMap<String, BTreeSet<String>>,
    autocomplete_cache: BTreeMap<String, BTreeSet<String>>,
    derived_summaries: BTreeMap<String, DerivedSummary>,
    suggestion_cache: Vec<SearchSuggestion>,
    pub(super) revoked_scopes: BTreeSet<String>,
    pub(super) forgotten_doc_ids: BTreeSet<String>,
    pub(super) indexing_paused: bool,
    pub(super) pause_reason: Option<PauseReason>,
    pub(super) metrics: SearchMetrics,
}

impl Default for SearchIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl SearchIndex {
    /// Creates an empty [`SearchIndex`] using [`SearchConfig::default`].
    pub fn new() -> Self {
        Self {
            config: SearchConfig::default(),
            documents: BTreeMap::new(),
            inverted_terms: BTreeMap::new(),
            ngram_index: BTreeMap::new(),
            autocomplete_cache: BTreeMap::new(),
            derived_summaries: BTreeMap::new(),
            suggestion_cache: Vec::new(),
            revoked_scopes: BTreeSet::new(),
            forgotten_doc_ids: BTreeSet::new(),
            indexing_paused: false,
            pause_reason: None,
            metrics: SearchMetrics::default(),
        }
    }

    /// Creates a validated [`SearchIndex`] with custom bounds and user exclusions.
    pub fn with_config(config: SearchConfig) -> Result<Self, SearchError> {
        let valid = config.validated()?;
        let mut idx = Self::new();
        idx.config = valid;
        Ok(idx)
    }

    pub fn config(&self) -> &SearchConfig {
        &self.config
    }

    pub fn metrics(&self) -> SearchMetrics {
        self.metrics
    }

    pub fn is_paused(&self) -> bool {
        self.indexing_paused
    }

    pub fn pause_reason(&self) -> Option<PauseReason> {
        self.pause_reason
    }

    /// Explicitly pauses or resumes background indexing (e.g. on low battery or input contention).
    ///
    /// Existing indexed documents remain queryable offline while indexing is paused.
    pub fn set_paused(&mut self, paused: bool, reason: Option<PauseReason>) {
        self.indexing_paused = paused;
        self.pause_reason = if paused {
            Some(reason.unwrap_or(PauseReason::UserRequested))
        } else {
            None
        };
        self.metrics.paused_for_power_or_input = paused
            && self
                .pause_reason
                .is_some_and(PauseReason::is_power_or_input);
    }

    /// Adds a user-excluded folder prefix and immediately purges matching indexed entries.
    pub fn add_excluded_folder(&mut self, folder: &str) -> Result<usize, SearchError> {
        if is_coarse_tier_token(folder) {
            return Err(SearchError::CoarseTierForbidden);
        }
        let norm = normalize_workspace_path(folder).map_err(|_| SearchError::InvalidInput)?;
        if !self.config.excluded_folders.iter().any(|f| f == &norm) {
            self.config.excluded_folders.push(norm);
        }
        let before = self.documents.len();
        self.rebuild_index();
        Ok(before.saturating_sub(self.documents.len()))
    }

    /// Adds a user-excluded application ID and immediately purges matching indexed entries.
    pub fn add_excluded_app(&mut self, app_id: &str) -> Result<usize, SearchError> {
        let trimmed = app_id.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(SearchError::InvalidInput);
        }
        let lower = trimmed.to_ascii_lowercase();
        if !self.config.excluded_apps.iter().any(|a| a == &lower) {
            self.config.excluded_apps.push(lower);
        }
        let before = self.documents.len();
        self.rebuild_index();
        Ok(before.saturating_sub(self.documents.len()))
    }

    /// Adds a user-excluded time period `[start_secs, end_secs]` and purges matching entries.
    pub fn add_excluded_time_window(
        &mut self,
        window: ExcludedTimeWindow,
    ) -> Result<usize, SearchError> {
        if window.start_secs > window.end_secs {
            return Err(SearchError::InvalidTimeRange);
        }
        self.config.excluded_time_windows.push(window);
        let before = self.documents.len();
        self.rebuild_index();
        Ok(before.saturating_sub(self.documents.len()))
    }

    /// Indexes or updates one canonical [`IndexedDocument`] subject to pause, exclusion,
    /// secret-marker, revocation, and memory/document quota checks.
    pub fn index_document(&mut self, doc: IndexedDocument) -> Result<(), SearchError> {
        if self.indexing_paused {
            self.metrics.paused_skips = self.metrics.paused_skips.saturating_add(1);
            return Err(SearchError::IndexingPaused);
        }
        let clean = self.validate_and_normalize_doc(doc)?;
        if self.forgotten_doc_ids.contains(&clean.doc_id) {
            return Err(SearchError::ItemForgotten);
        }
        if self.is_doc_revoked(&clean) {
            return Err(SearchError::SourceRevoked);
        }
        if self.is_doc_user_excluded(&clean) {
            return Err(SearchError::UserExcluded);
        }

        let is_update = self.documents.contains_key(&clean.doc_id);
        if !is_update && self.documents.len() >= self.config.max_docs {
            return Err(SearchError::QuotaExceeded);
        }
        let old_bytes = self
            .documents
            .get(&clean.doc_id)
            .map(estimate_doc_bytes)
            .unwrap_or(0);
        let new_bytes = estimate_doc_bytes(&clean);
        let projected = self
            .metrics
            .index_bytes
            .saturating_sub(old_bytes)
            .saturating_add(new_bytes);
        if projected > self.config.max_index_bytes {
            return Err(SearchError::QuotaExceeded);
        }

        if is_update {
            self.remove_derived_for_doc(&clean.doc_id);
        }
        self.insert_derived_for_doc(&clean);
        self.documents.insert(clean.doc_id.clone(), clean);
        self.recompute_index_stats();
        Ok(())
    }

    /// Executes an ACL-enforced offline faceted, temporal, and optional local semantic search.
    pub fn query(
        &mut self,
        query: &SearchQuery,
        caller: &CallerAuthView,
    ) -> Result<SearchResponse, SearchError> {
        if let (Some(start), Some(end)) = (query.time_start_secs, query.time_end_secs)
            && start > end
        {
            return Err(SearchError::InvalidTimeRange);
        }
        if is_coarse_tier_token(&caller.space_id) {
            return Err(SearchError::CoarseTierForbidden);
        }
        for scope in &caller.authorized_scopes {
            if is_coarse_tier_token(scope) {
                return Err(SearchError::CoarseTierForbidden);
            }
        }

        let limit = if query.limit == 0 {
            DEFAULT_SEARCH_LIMIT
        } else {
            query.limit.min(MAX_SEARCH_LIMIT)
        };
        let q_tokens = query.text.as_deref().map(tokenize_text).unwrap_or_default();
        let q_trigrams = extract_trigrams_from_tokens(&q_tokens);

        let mut work_units: u64 = 1;
        let mut candidate_ids: BTreeSet<String> = BTreeSet::new();

        if q_tokens.is_empty() {
            for doc_id in self.documents.keys() {
                work_units = work_units.saturating_add(1);
                candidate_ids.insert(doc_id.clone());
            }
        } else {
            for tok in &q_tokens {
                work_units = work_units.saturating_add(1);
                if let Some(postings) = self.inverted_terms.get(tok) {
                    work_units = work_units.saturating_add(postings.len() as u64);
                    for id in postings {
                        candidate_ids.insert(id.clone());
                    }
                }
            }
            if query.enable_local_semantic_ranking {
                for gram in &q_trigrams {
                    work_units = work_units.saturating_add(1);
                    if let Some(postings) = self.ngram_index.get(gram) {
                        work_units = work_units.saturating_add(postings.len() as u64);
                        for id in postings {
                            candidate_ids.insert(id.clone());
                        }
                    }
                }
            }
        }

        let mut scored: Vec<SearchHit> = Vec::new();
        for doc_id in &candidate_ids {
            let Some(doc) = self.documents.get(doc_id) else {
                continue;
            };
            // ACL gate ALWAYS executes before any facet scoring, counting, or clarification.
            if !self.authorizes_doc(caller, doc) || !matches_facets(doc, query) {
                continue;
            }
            work_units = work_units.saturating_add(1);

            if q_tokens.is_empty() {
                scored.push(build_hit(
                    doc,
                    SearchResultKind::ConfirmedExact,
                    1000 + u32::from(doc.verified_test_status.is_verified_pass()) * 50,
                    String::from("exact_facet_temporal_match"),
                ));
                continue;
            }

            let doc_tokens = doc_token_set(doc);
            let matched_exact = q_tokens.iter().filter(|t| doc_tokens.contains(*t)).count();
            if matched_exact == q_tokens.len() {
                let title_tokens = tokenize_text(&doc.title);
                let title_hits = q_tokens
                    .iter()
                    .filter(|t| title_tokens.iter().any(|tt| tt == *t))
                    .count() as u32;
                let score = 1000u32
                    .saturating_add((matched_exact as u32).saturating_mul(100))
                    .saturating_add(title_hits.saturating_mul(150))
                    .saturating_add(u32::from(doc.verified_test_status.is_verified_pass()) * 50);
                scored.push(build_hit(
                    doc,
                    SearchResultKind::ConfirmedExact,
                    score,
                    format!("exact_keyword_and_facet_match(tokens={matched_exact})"),
                ));
                continue;
            }

            if query.enable_local_semantic_ranking {
                let doc_trigrams = extract_trigrams_from_tokens(&doc.terms);
                let shared_trigrams = q_trigrams
                    .iter()
                    .filter(|g| doc_trigrams.contains(*g))
                    .count() as u32;
                let prefix_matches = count_prefix_stem_matches(&q_tokens, &doc.terms);
                let trigram_denom = (q_trigrams.len().max(1)) as u32;
                let trigram_score = shared_trigrams.saturating_mul(300) / trigram_denom;
                let sem_score = (matched_exact as u32)
                    .saturating_mul(180)
                    .saturating_add(prefix_matches.saturating_mul(140))
                    .saturating_add(trigram_score);
                if sem_score >= SEMANTIC_SCORE_THRESHOLD {
                    scored.push(build_hit(
                        doc,
                        SearchResultKind::SuggestedSemantic,
                        sem_score.min(999),
                        format!(
                            "local_semantic_ngram_tf(score={sem_score},exact={matched_exact},prefix={prefix_matches},trigrams={shared_trigrams}/{trigram_denom})"
                        ),
                    ));
                }
            }
        }

        scored.sort_by(|a, b| {
            let kind_ord = (a.result_kind != SearchResultKind::ConfirmedExact)
                .cmp(&(b.result_kind != SearchResultKind::ConfirmedExact));
            kind_ord
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| b.timestamp_secs.cmp(&a.timestamp_secs))
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });

        let visible_match_count = scored.len();
        let clarification_needed = build_clarification(query, &scored);
        scored.truncate(limit);

        let kw_count = scored
            .iter()
            .filter(|h| h.result_kind == SearchResultKind::ConfirmedExact)
            .count() as u64;
        let sem_count = scored
            .iter()
            .filter(|h| h.result_kind == SearchResultKind::SuggestedSemantic)
            .count() as u64;

        self.metrics.keyword_hits = self.metrics.keyword_hits.saturating_add(kw_count);
        self.metrics.semantic_hits = self.metrics.semantic_hits.saturating_add(sem_count);
        self.metrics.total_queries = self.metrics.total_queries.saturating_add(1);
        self.metrics.total_work_units = self.metrics.total_work_units.saturating_add(work_units);
        self.metrics.avg_work_units =
            self.metrics.total_work_units / self.metrics.total_queries.max(1);

        Ok(SearchResponse {
            hits: scored,
            visible_match_count,
            clarification_needed,
            work_units,
            semantic_ranking_used: query.enable_local_semantic_ranking,
        })
    }

    /// Returns ACL-filtered autocomplete suggestions matching `prefix`.
    ///
    /// Never surfaces terms whose backing documents are unauthorized, revoked, or forgotten.
    pub fn autocomplete(&self, prefix: &str, caller: &CallerAuthView, limit: usize) -> Vec<String> {
        let norm_prefix = prefix.trim().to_ascii_lowercase();
        if norm_prefix.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (term, doc_ids) in &self.autocomplete_cache {
            if !term.starts_with(&norm_prefix) {
                continue;
            }
            let authorized = doc_ids.iter().any(|id| {
                self.documents
                    .get(id)
                    .is_some_and(|doc| self.authorizes_doc(caller, doc))
            });
            if authorized {
                out.push(term.clone());
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }

    /// Returns the derived summary for `doc_id` iff the caller is currently authorized.
    pub fn derived_summary(
        &self,
        doc_id: &str,
        caller: &CallerAuthView,
    ) -> Option<&DerivedSummary> {
        let doc = self.documents.get(doc_id)?;
        if !self.authorizes_doc(caller, doc) {
            return None;
        }
        self.derived_summaries.get(doc_id)
    }

    /// Returns ACL-filtered search suggestions derived from indexed documents.
    pub fn suggestions(&self, caller: &CallerAuthView, limit: usize) -> Vec<SearchSuggestion> {
        let mut out = Vec::new();
        for item in &self.suggestion_cache {
            if out.len() >= limit {
                break;
            }
            if self
                .documents
                .get(&item.doc_id)
                .is_some_and(|doc| self.authorizes_doc(caller, doc))
            {
                out.push(item.clone());
            }
        }
        out
    }

    /// Counts only documents visible to `caller` (never exposes global cross-account counts).
    pub fn visible_doc_count(&self, caller: &CallerAuthView) -> usize {
        self.documents
            .values()
            .filter(|doc| self.authorizes_doc(caller, doc))
            .count()
    }

    /// Immediately revokes a source scope (`"/work/..."`, `"project:<id>"`, `"app:<id>"`,
    /// or `"space:<id>"`) and scrubs all matching docs, summaries, suggestions, and autocomplete.
    pub fn revoke_source(&mut self, scope: &str) -> Result<RevocationReport, SearchError> {
        let canonical = canonicalize_revocation_scope(scope)?;
        self.revoked_scopes.insert(canonical);

        let to_remove: Vec<String> = self
            .documents
            .values()
            .filter(|doc| self.is_doc_revoked(doc))
            .map(|doc| doc.doc_id.clone())
            .collect();

        let mut report = RevocationReport::default();
        for doc_id in to_remove {
            if self.documents.remove(&doc_id).is_some() {
                report.removed_docs += 1;
            }
            let (s_sum, s_sug, s_ac) = self.remove_derived_for_doc(&doc_id);
            report.scrubbed_summaries += s_sum;
            report.scrubbed_suggestions += s_sug;
            report.scrubbed_autocomplete_entries += s_ac;
        }
        self.recompute_index_stats();
        Ok(report)
    }

    /// Immediately forgets `doc_id` across documents, derived summaries, suggestions,
    /// autocomplete caches, and inverted/n-gram indexes, and remembers the tombstone across reboot.
    pub fn forget_item(&mut self, doc_id: &str) -> Result<bool, SearchError> {
        let trimmed = doc_id.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(SearchError::InvalidInput);
        }
        self.forgotten_doc_ids.insert(String::from(trimmed));
        let existed = self.documents.remove(trimmed).is_some();
        self.remove_derived_for_doc(trimmed);
        self.recompute_index_stats();
        Ok(existed)
    }

    /// Drops and deterministically rebuilds all derived indexes, autocomplete tables, summaries,
    /// and suggestions from surviving non-revoked, non-forgotten, non-excluded documents.
    pub fn rebuild_index(&mut self) {
        self.inverted_terms.clear();
        self.ngram_index.clear();
        self.autocomplete_cache.clear();
        self.derived_summaries.clear();
        self.suggestion_cache.clear();

        let surviving: Vec<IndexedDocument> = self
            .documents
            .values()
            .filter(|doc| {
                !self.forgotten_doc_ids.contains(&doc.doc_id)
                    && !self.is_doc_revoked(doc)
                    && !self.is_doc_user_excluded(doc)
                    && is_hard_excluded_path(&doc.path).is_none()
                    && !self.doc_has_sensitive_marker(doc)
            })
            .cloned()
            .collect();

        self.documents.clear();
        for doc in surviving {
            self.insert_derived_for_doc(&doc);
            self.documents.insert(doc.doc_id.clone(), doc);
        }
        self.recompute_index_stats();
    }

    pub(super) fn authorizes_doc(&self, caller: &CallerAuthView, doc: &IndexedDocument) -> bool {
        if caller.space_id != doc.space_id {
            return false;
        }
        if self.forgotten_doc_ids.contains(&doc.doc_id)
            || self.is_doc_revoked(doc)
            || self.is_doc_user_excluded(doc)
            || is_hard_excluded_path(&doc.path).is_some()
        {
            return false;
        }
        if caller.is_admin && caller.authorized_scopes.is_empty() {
            return true;
        }
        caller.authorized_scopes.iter().any(|raw| {
            !is_coarse_tier_token(raw)
                && normalize_workspace_path(raw)
                    .ok()
                    .is_some_and(|scope| scope != "/" && path_within_scope(&doc.path, &scope))
        })
    }

    pub(super) fn is_doc_revoked(&self, doc: &IndexedDocument) -> bool {
        for scope in &self.revoked_scopes {
            if let Some(proj) = scope.strip_prefix("project:") {
                if doc.project_id == proj {
                    return true;
                }
            } else if let Some(app) = scope.strip_prefix("app:") {
                if doc.app_id.eq_ignore_ascii_case(app) {
                    return true;
                }
            } else if let Some(sp) = scope.strip_prefix("space:") {
                if doc.space_id == sp {
                    return true;
                }
            } else if path_within_scope(&doc.path, scope) {
                return true;
            }
        }
        false
    }

    pub(super) fn is_doc_user_excluded(&self, doc: &IndexedDocument) -> bool {
        if self
            .config
            .excluded_folders
            .iter()
            .any(|folder| path_within_scope(&doc.path, folder))
        {
            return true;
        }
        if self
            .config
            .excluded_apps
            .iter()
            .any(|app| doc.app_id.eq_ignore_ascii_case(app))
        {
            return true;
        }
        self.config
            .excluded_time_windows
            .iter()
            .any(|win| win.contains(doc.timestamp_secs))
    }

    pub(super) fn doc_has_sensitive_marker(&self, doc: &IndexedDocument) -> bool {
        let extra = &self.config.synthetic_secret_markers;
        contains_sensitive_marker(&doc.path, extra)
            || contains_sensitive_marker(&doc.title, extra)
            || contains_sensitive_marker(&doc.excerpt_text, extra)
            || contains_sensitive_marker(&doc.provenance_ref, extra)
            || contains_sensitive_marker(&doc.revision, extra)
            || doc
                .terms
                .iter()
                .any(|t| contains_sensitive_marker(t, extra))
    }

    pub(super) fn validate_and_normalize_doc(
        &self,
        mut doc: IndexedDocument,
    ) -> Result<IndexedDocument, SearchError> {
        doc.doc_id = validate_id(&doc.doc_id)?;
        doc.space_id = validate_id(&doc.space_id)?;
        doc.project_id = validate_id(&doc.project_id)?;
        doc.app_id = validate_id(&doc.app_id)?;
        doc.revision = validate_non_empty_field(&doc.revision, 96)?;
        doc.provenance_ref = validate_non_empty_field(&doc.provenance_ref, 160)?;
        doc.title = truncate_clean(&doc.title, MAX_TITLE_BYTES)?;
        doc.excerpt_text = truncate_clean(&doc.excerpt_text, MAX_EXCERPT_BYTES)?;

        if is_coarse_tier_token(&doc.space_id)
            || is_coarse_tier_token(&doc.project_id)
            || is_coarse_tier_token(&doc.app_id)
        {
            return Err(SearchError::CoarseTierForbidden);
        }

        let norm_path =
            normalize_workspace_path(&doc.path).map_err(|_| SearchError::InvalidInput)?;
        if is_hard_excluded_path(&norm_path).is_some() {
            return Err(SearchError::HardExcludedPath);
        }
        doc.path = norm_path;

        if is_forbidden_capture_source(&doc) {
            return Err(SearchError::ForbiddenCaptureSource);
        }
        if self.doc_has_sensitive_marker(&doc) {
            return Err(SearchError::SensitiveMarkerRejected);
        }

        let mut merged_terms: BTreeSet<String> = BTreeSet::new();
        for t in &doc.terms {
            for tok in tokenize_text(t) {
                merged_terms.insert(tok);
            }
        }
        for field in [
            doc.title.as_str(),
            doc.excerpt_text.as_str(),
            doc.path.as_str(),
            doc.project_id.as_str(),
            doc.revision.as_str(),
        ] {
            for tok in tokenize_text(field) {
                merged_terms.insert(tok);
            }
        }
        doc.terms = merged_terms.into_iter().take(MAX_TOKENS_PER_DOC).collect();
        Ok(doc)
    }

    fn insert_derived_for_doc(&mut self, doc: &IndexedDocument) {
        for term in &doc.terms {
            self.inverted_terms
                .entry(term.clone())
                .or_default()
                .insert(doc.doc_id.clone());
            self.autocomplete_cache
                .entry(term.clone())
                .or_default()
                .insert(doc.doc_id.clone());
        }
        let title_key = doc.title.trim().to_ascii_lowercase();
        if !title_key.is_empty() {
            self.autocomplete_cache
                .entry(title_key)
                .or_default()
                .insert(doc.doc_id.clone());
        }
        for gram in extract_trigrams_from_tokens(&doc.terms) {
            self.ngram_index
                .entry(gram)
                .or_default()
                .insert(doc.doc_id.clone());
        }
        self.derived_summaries.insert(
            doc.doc_id.clone(),
            DerivedSummary {
                doc_id: doc.doc_id.clone(),
                title: doc.title.clone(),
                revision: doc.revision.clone(),
                summary_text: format!(
                    "{} [{} @ {}]: {}",
                    doc.title, doc.project_id, doc.revision, doc.excerpt_text
                ),
                keywords: doc.terms.iter().take(8).cloned().collect(),
            },
        );
        self.suggestion_cache.push(SearchSuggestion {
            doc_id: doc.doc_id.clone(),
            label: format!("{} ({})", doc.title, doc.project_id),
            source_path: doc.path.clone(),
        });
    }

    fn remove_derived_for_doc(&mut self, doc_id: &str) -> (usize, usize, usize) {
        self.inverted_terms.retain(|_, set| {
            set.remove(doc_id);
            !set.is_empty()
        });
        self.ngram_index.retain(|_, set| {
            set.remove(doc_id);
            !set.is_empty()
        });
        let mut ac_scrubbed = 0usize;
        self.autocomplete_cache.retain(|_, set| {
            if set.remove(doc_id) {
                ac_scrubbed += 1;
            }
            !set.is_empty()
        });
        let sum_scrubbed = usize::from(self.derived_summaries.remove(doc_id).is_some());
        let before_sug = self.suggestion_cache.len();
        self.suggestion_cache.retain(|s| s.doc_id != doc_id);
        let sug_scrubbed = before_sug.saturating_sub(self.suggestion_cache.len());
        (sum_scrubbed, sug_scrubbed, ac_scrubbed)
    }

    fn recompute_index_stats(&mut self) {
        self.metrics.doc_count = self.documents.len();
        self.metrics.index_bytes = self.documents.values().map(estimate_doc_bytes).sum();
    }
}
