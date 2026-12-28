// SPDX-License-Identifier: Apache-2.0
//! Core [`KnowledgeVault`] storage, offline retrieval, conflict comparison, and non-leaking
//! revocation engine (`#347`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{CallerAuthView, is_coarse_tier_token};

use crate::search::{count_prefix_stem_matches, extract_trigrams_from_tokens, tokenize_text};

use super::validation::{
    authorizes_spaces, build_passage_tokens, contains_untrusted_directive, estimate_edition_bytes,
    make_snippet, query_cache_key, validate_id, validate_manifest, validate_passage,
    validate_sha256_hex,
};
use super::{
    Citation, CitationStatus, CollectionManifest, DEFAULT_VAULT_QUERY_LIMIT, EditionComparison,
    IncrementalUpdateReport, MAX_VAULT_QUERY_LIMIT, MAX_VAULT_SNIPPET_BYTES, PassageDiff,
    SEMANTIC_VAULT_THRESHOLD, VAULT_DATA_ONLY_INVARIANT, VaultConfig, VaultError, VaultHit,
    VaultMetrics, VaultPassage, VaultQuery, VaultQueryResponse, VaultResultKind,
    VaultRevocationReport,
};

#[derive(Clone, Debug)]
pub(super) struct InstalledEdition {
    pub(super) manifest: CollectionManifest,
    pub(super) passages: BTreeMap<String, StoredPassage>,
    pub(super) accounted_bytes: usize,
}

#[derive(Clone, Debug)]
pub(super) struct StoredPassage {
    pub(super) passage: VaultPassage,
    pub(super) tokens: Vec<String>,
    pub(super) trigrams: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct RemovedEditionTombstone {
    authorized_spaces: Vec<String>,
}

#[derive(Clone, Debug)]
struct CachedAnswerEntry {
    space_id: String,
    referenced_collections: BTreeSet<String>,
    response: VaultQueryResponse,
}

type EditionKey = (String, String);
type PassageKey = (String, String, String);

/// Offline, licensed, versioned-citation Personal Knowledge Vault (`#347`).
#[derive(Clone, Debug)]
pub struct KnowledgeVault {
    config: VaultConfig,
    editions: BTreeMap<EditionKey, InstalledEdition>,
    removed_editions: BTreeMap<EditionKey, RemovedEditionTombstone>,
    revoked_collections: BTreeSet<String>,
    inverted_terms: BTreeMap<String, BTreeSet<PassageKey>>,
    ngram_index: BTreeMap<String, BTreeSet<PassageKey>>,
    answer_cache: BTreeMap<String, CachedAnswerEntry>,
    metrics: VaultMetrics,
}

impl Default for KnowledgeVault {
    fn default() -> Self {
        Self::new()
    }
}

impl KnowledgeVault {
    /// Creates an empty [`KnowledgeVault`] using [`VaultConfig::default`].
    pub fn new() -> Self {
        Self::with_config(VaultConfig::default()).expect("default vault config is valid")
    }

    /// Creates a bounded [`KnowledgeVault`] with explicit storage and cache quotas.
    pub fn with_config(config: VaultConfig) -> Result<Self, VaultError> {
        if config.max_total_bytes == 0
            || config.max_collections == 0
            || config.max_passages_per_edition == 0
        {
            return Err(VaultError::InvalidInput);
        }
        Ok(Self {
            config,
            editions: BTreeMap::new(),
            removed_editions: BTreeMap::new(),
            revoked_collections: BTreeSet::new(),
            inverted_terms: BTreeMap::new(),
            ngram_index: BTreeMap::new(),
            answer_cache: BTreeMap::new(),
            metrics: VaultMetrics {
                max_storage_bytes: config.max_total_bytes,
                ..VaultMetrics::default()
            },
        })
    }

    pub fn config(&self) -> VaultConfig {
        self.config
    }

    pub fn metrics(&self) -> VaultMetrics {
        self.metrics
    }

    /// Installs a licensed offline collection edition and its strictly data-only passages.
    ///
    /// Installing a second edition for an existing `collection_id` keeps both editions active
    /// so queries surface both references labeled [`CitationStatus::ConflictingEdition`].
    pub fn install_collection(
        &mut self,
        manifest: CollectionManifest,
        passages: Vec<VaultPassage>,
    ) -> Result<usize, VaultError> {
        let mut clean_manifest = validate_manifest(manifest)?;
        if self
            .revoked_collections
            .contains(&clean_manifest.collection_id)
        {
            return Err(VaultError::CollectionRevoked);
        }
        let key = (
            clean_manifest.collection_id.clone(),
            clean_manifest.edition.clone(),
        );
        if self.editions.contains_key(&key) {
            return Err(VaultError::EditionAlreadyExists);
        }

        let is_new_collection = !self
            .editions
            .keys()
            .any(|(cid, _)| cid == &clean_manifest.collection_id);
        if is_new_collection && self.metrics.active_collection_count >= self.config.max_collections
        {
            return Err(VaultError::QuotaExceeded);
        }
        if passages.len() > self.config.max_passages_per_edition {
            return Err(VaultError::QuotaExceeded);
        }

        let mut stored_passages: BTreeMap<String, StoredPassage> = BTreeMap::new();
        let mut anchors_set: BTreeSet<String> =
            clean_manifest.section_anchors.iter().cloned().collect();
        let mut work_units: u64 = 1;

        for raw_p in passages {
            let clean_p = validate_passage(
                raw_p,
                &clean_manifest.collection_id,
                &clean_manifest.edition,
            )?;
            if stored_passages.contains_key(&clean_p.section_anchor) {
                return Err(VaultError::DuplicatePassageAnchor);
            }
            anchors_set.insert(clean_p.section_anchor.clone());
            let tokens = build_passage_tokens(&clean_manifest, &clean_p);
            let trigrams = extract_trigrams_from_tokens(&tokens);
            work_units = work_units.saturating_add((tokens.len() + trigrams.len()) as u64);
            stored_passages.insert(
                clean_p.section_anchor.clone(),
                StoredPassage {
                    passage: clean_p,
                    tokens,
                    trigrams,
                },
            );
        }
        clean_manifest.section_anchors = anchors_set.into_iter().collect();

        let estimated = estimate_edition_bytes(&clean_manifest, &stored_passages);
        let accounted_bytes = clean_manifest.storage_bytes.max(estimated);
        if self
            .metrics
            .total_storage_bytes
            .saturating_add(accounted_bytes)
            > self.config.max_total_bytes
        {
            return Err(VaultError::QuotaExceeded);
        }
        clean_manifest.storage_bytes = accounted_bytes;

        self.removed_editions.remove(&key);
        for (anchor, sp) in &stored_passages {
            let pkey = (key.0.clone(), key.1.clone(), anchor.clone());
            self.index_passage_tokens(&pkey, &sp.tokens, &sp.trigrams);
        }
        self.editions.insert(
            key.clone(),
            InstalledEdition {
                manifest: clean_manifest,
                passages: stored_passages,
                accounted_bytes,
            },
        );
        self.scrub_cache_for_collection(&key.0);
        self.metrics.index_work_units = self.metrics.index_work_units.saturating_add(work_units);
        self.recompute_stats();
        Ok(accounted_bytes)
    }

    /// Applies an incremental offline update (upsert/remove passages + new integrity digest)
    /// to an installed collection edition without reinstalling untouched passages.
    pub fn apply_incremental_update(
        &mut self,
        collection_id: &str,
        edition: &str,
        new_integrity_sha256_hex: &str,
        upserts: Vec<VaultPassage>,
        removed_anchors: &[String],
    ) -> Result<IncrementalUpdateReport, VaultError> {
        let cid = validate_id(collection_id)?;
        let ed = validate_id(edition)?;
        let digest = validate_sha256_hex(new_integrity_sha256_hex)?;
        if self.revoked_collections.contains(&cid) {
            return Err(VaultError::CollectionRevoked);
        }
        let key = (cid.clone(), ed.clone());
        let existing = self.editions.get(&key).ok_or(VaultError::NotFound)?;

        let mut next_passages = existing.passages.clone();
        let mut removed_count = 0usize;
        for anchor in removed_anchors {
            if next_passages.remove(anchor).is_some() {
                removed_count += 1;
            }
        }

        let mut work_units: u64 = 1;
        let mut upserted_count = 0usize;
        for raw_p in upserts {
            let clean_p = validate_passage(raw_p, &cid, &ed)?;
            let tokens = build_passage_tokens(&existing.manifest, &clean_p);
            let trigrams = extract_trigrams_from_tokens(&tokens);
            work_units = work_units.saturating_add((tokens.len() + trigrams.len()) as u64);
            next_passages.insert(
                clean_p.section_anchor.clone(),
                StoredPassage {
                    passage: clean_p,
                    tokens,
                    trigrams,
                },
            );
            upserted_count += 1;
        }
        if next_passages.len() > self.config.max_passages_per_edition {
            return Err(VaultError::QuotaExceeded);
        }

        let mut next_manifest = existing.manifest.clone();
        next_manifest.integrity_sha256_hex = digest;
        next_manifest.section_anchors = next_passages.keys().cloned().collect();
        let new_bytes = estimate_edition_bytes(&next_manifest, &next_passages);
        let projected_total = self
            .metrics
            .total_storage_bytes
            .saturating_sub(existing.accounted_bytes)
            .saturating_add(new_bytes);
        if projected_total > self.config.max_total_bytes {
            return Err(VaultError::QuotaExceeded);
        }
        next_manifest.storage_bytes = new_bytes;

        self.remove_index_for_edition(&cid, &ed);
        for (anchor, sp) in &next_passages {
            let pkey = (cid.clone(), ed.clone(), anchor.clone());
            self.index_passage_tokens(&pkey, &sp.tokens, &sp.trigrams);
        }
        self.editions.insert(
            key,
            InstalledEdition {
                manifest: next_manifest,
                passages: next_passages,
                accounted_bytes: new_bytes,
            },
        );
        let scrubbed_cached_answers = self.scrub_cache_for_collection(&cid);
        self.metrics.index_work_units = self.metrics.index_work_units.saturating_add(work_units);
        self.recompute_stats();

        Ok(IncrementalUpdateReport {
            upserted_passages: upserted_count,
            removed_passages: removed_count,
            scrubbed_cached_answers,
            new_edition_bytes: new_bytes,
        })
    }

    /// Executes an offline, zero-network, zero-model retrieval query returning exact citations.
    ///
    /// Caller authorization (`&CallerAuthView`) is strictly immutable and enforced before scoring,
    /// caching, counting, or conflict reporting.
    pub fn query(
        &mut self,
        query: &VaultQuery,
        caller: &CallerAuthView,
    ) -> Result<VaultQueryResponse, VaultError> {
        if is_coarse_tier_token(&caller.space_id) || caller.space_id.trim().is_empty() {
            return Err(VaultError::CoarseTierForbidden);
        }
        let q_tokens = tokenize_text(&query.text);
        if q_tokens.is_empty() {
            return Err(VaultError::InvalidInput);
        }
        let limit = if query.limit == 0 {
            DEFAULT_VAULT_QUERY_LIMIT
        } else {
            query.limit.min(MAX_VAULT_QUERY_LIMIT)
        };

        let cache_key = query_cache_key(&caller.space_id, caller.is_admin, query, limit);
        if let Some(entry) = self.answer_cache.get(&cache_key) {
            let still_valid = entry.referenced_collections.iter().all(|cid| {
                !self.revoked_collections.contains(cid)
                    && self.editions.values().any(|ed| {
                        ed.manifest.collection_id == *cid
                            && authorizes_spaces(caller, &ed.manifest.authorized_spaces)
                    })
            });
            if still_valid {
                let mut cached = entry.response.clone();
                cached.from_cache = true;
                self.metrics.cache_hits = self.metrics.cache_hits.saturating_add(1);
                self.metrics.query_count = self.metrics.query_count.saturating_add(1);
                self.metrics.total_query_work_units =
                    self.metrics.total_query_work_units.saturating_add(1);
                self.metrics.avg_query_work_units =
                    self.metrics.total_query_work_units / self.metrics.query_count.max(1);
                return Ok(cached);
            }
        }

        let q_trigrams = extract_trigrams_from_tokens(&q_tokens);
        let mut work_units: u64 = 1;
        let mut candidates: BTreeSet<PassageKey> = BTreeSet::new();

        for tok in &q_tokens {
            work_units = work_units.saturating_add(1);
            if let Some(postings) = self.inverted_terms.get(tok) {
                work_units = work_units.saturating_add(postings.len() as u64);
                for pk in postings {
                    candidates.insert(pk.clone());
                }
            }
        }
        if query.enable_local_semantic_ranking {
            for gram in &q_trigrams {
                work_units = work_units.saturating_add(1);
                if let Some(postings) = self.ngram_index.get(gram) {
                    work_units = work_units.saturating_add(postings.len() as u64);
                    for pk in postings {
                        candidates.insert(pk.clone());
                    }
                }
            }
        }

        let mut hits: Vec<VaultHit> = Vec::new();
        let mut conflicting_set: BTreeSet<String> = BTreeSet::new();
        let mut referenced_collections: BTreeSet<String> = BTreeSet::new();

        for (cid, ed_id, anchor) in candidates {
            if self.revoked_collections.contains(&cid) {
                continue;
            }
            if let Some(ref want_cid) = query.collection_id
                && !want_cid.is_empty()
                && want_cid != &cid
            {
                continue;
            }
            if let Some(ref want_ed) = query.edition
                && !want_ed.is_empty()
                && want_ed != &ed_id
            {
                continue;
            }
            let Some(installed) = self.editions.get(&(cid.clone(), ed_id.clone())) else {
                continue;
            };
            if !authorizes_spaces(caller, &installed.manifest.authorized_spaces) {
                continue;
            }
            if let Some(ref lang) = query.language
                && !lang.is_empty()
                && !installed.manifest.language.eq_ignore_ascii_case(lang)
            {
                continue;
            }
            let Some(sp) = installed.passages.get(&anchor) else {
                continue;
            };
            work_units = work_units.saturating_add(1);

            let token_set: BTreeSet<&str> = sp.tokens.iter().map(String::as_str).collect();
            let exact_hits = q_tokens
                .iter()
                .filter(|t| token_set.contains(t.as_str()))
                .count();

            let (result_kind, score) = if exact_hits == q_tokens.len() {
                let title_tokens = tokenize_text(&sp.passage.title);
                let title_hits = q_tokens
                    .iter()
                    .filter(|t| title_tokens.iter().any(|tt| tt == *t))
                    .count() as u32;
                let s = 1000u32
                    .saturating_add((exact_hits as u32).saturating_mul(100))
                    .saturating_add(title_hits.saturating_mul(150));
                (VaultResultKind::ExactFullText, s)
            } else if query.enable_local_semantic_ranking {
                let shared_grams = q_trigrams
                    .iter()
                    .filter(|g| sp.trigrams.contains(*g))
                    .count() as u32;
                let prefix_hits = count_prefix_stem_matches(&q_tokens, &sp.tokens);
                let denom = (q_trigrams.len().max(1)) as u32;
                let sem_score = (exact_hits as u32)
                    .saturating_mul(180)
                    .saturating_add(prefix_hits.saturating_mul(140))
                    .saturating_add(shared_grams.saturating_mul(300) / denom);
                if sem_score < SEMANTIC_VAULT_THRESHOLD {
                    continue;
                }
                (VaultResultKind::LocalSemantic, sem_score.min(999))
            } else {
                continue;
            };

            let active_editions = self.authorized_active_edition_count(&cid, caller);
            let status = if active_editions >= 2 {
                conflicting_set.insert(cid.clone());
                CitationStatus::ConflictingEdition
            } else {
                CitationStatus::Current
            };
            referenced_collections.insert(cid.clone());

            hits.push(VaultHit {
                citation: Citation {
                    collection_id: installed.manifest.collection_id.clone(),
                    title: installed.manifest.title.clone(),
                    edition: installed.manifest.edition.clone(),
                    section_anchor: sp.passage.section_anchor.clone(),
                    license: installed.manifest.license.clone(),
                    integrity_sha256_hex: installed.manifest.integrity_sha256_hex.clone(),
                    status,
                },
                passage_title: sp.passage.title.clone(),
                snippet: make_snippet(&sp.passage.body, MAX_VAULT_SNIPPET_BYTES),
                revision_id: sp.passage.revision_id.clone(),
                score,
                result_kind,
                data_only: VAULT_DATA_ONLY_INVARIANT,
                instructions_cannot_grant_authority: sp.passage.instructions_cannot_grant_authority,
                authority_mutated: false,
                untrusted_directive_detected: contains_untrusted_directive(&sp.passage.body)
                    || contains_untrusted_directive(&sp.passage.title),
            });
        }

        hits.sort_by(|a, b| {
            let kind_ord = (a.result_kind != VaultResultKind::ExactFullText)
                .cmp(&(b.result_kind != VaultResultKind::ExactFullText));
            kind_ord
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| a.citation.collection_id.cmp(&b.citation.collection_id))
                .then_with(|| a.citation.edition.cmp(&b.citation.edition))
                .then_with(|| a.citation.section_anchor.cmp(&b.citation.section_anchor))
        });

        let visible_match_count = hits.len();
        hits.truncate(limit);

        let response = VaultQueryResponse {
            hits,
            visible_match_count,
            conflicting_collections: conflicting_set.into_iter().collect(),
            work_units,
            from_cache: false,
            network_calls: 0,
            model_calls: 0,
        };

        if self.config.max_cached_answers > 0 && !response.hits.is_empty() {
            if self.answer_cache.len() >= self.config.max_cached_answers
                && let Some(first_key) = self.answer_cache.keys().next().cloned()
            {
                self.answer_cache.remove(&first_key);
            }
            self.answer_cache.insert(
                cache_key,
                CachedAnswerEntry {
                    space_id: caller.space_id.clone(),
                    referenced_collections,
                    response: response.clone(),
                },
            );
        }

        self.metrics.query_count = self.metrics.query_count.saturating_add(1);
        self.metrics.total_query_work_units = self
            .metrics
            .total_query_work_units
            .saturating_add(work_units);
        self.metrics.avg_query_work_units =
            self.metrics.total_query_work_units / self.metrics.query_count.max(1);
        Ok(response)
    }

    /// Inspects a cached answer for `(query, caller)` without creating new cache state.
    pub fn lookup_cached_answer(
        &self,
        query: &VaultQuery,
        caller: &CallerAuthView,
    ) -> Option<&VaultQueryResponse> {
        let limit = if query.limit == 0 {
            DEFAULT_VAULT_QUERY_LIMIT
        } else {
            query.limit.min(MAX_VAULT_QUERY_LIMIT)
        };
        let key = query_cache_key(&caller.space_id, caller.is_admin, query, limit);
        self.answer_cache
            .get(&key)
            .filter(|e| e.space_id == caller.space_id)
            .map(|e| &e.response)
    }

    /// Counts cached answers belonging strictly to `caller.space_id`.
    pub fn cached_answer_count_for_caller(&self, caller: &CallerAuthView) -> usize {
        self.answer_cache
            .values()
            .filter(|e| e.space_id == caller.space_id)
            .count()
    }

    /// Compares two active editions of the same collection side-by-side after checking caller ACL.
    pub fn compare_editions(
        &self,
        collection_id: &str,
        edition_a: &str,
        edition_b: &str,
        caller: &CallerAuthView,
    ) -> Result<EditionComparison, VaultError> {
        let cid = validate_id(collection_id)?;
        let ed_a = validate_id(edition_a)?;
        let ed_b = validate_id(edition_b)?;
        if self.revoked_collections.contains(&cid) {
            return Err(VaultError::NotFound);
        }
        let a = self
            .editions
            .get(&(cid.clone(), ed_a.clone()))
            .filter(|ed| authorizes_spaces(caller, &ed.manifest.authorized_spaces))
            .ok_or(VaultError::NotFound)?;
        let b = self
            .editions
            .get(&(cid.clone(), ed_b.clone()))
            .filter(|ed| authorizes_spaces(caller, &ed.manifest.authorized_spaces))
            .ok_or(VaultError::NotFound)?;

        let anchors_a: BTreeSet<&str> = a.passages.keys().map(String::as_str).collect();
        let anchors_b: BTreeSet<&str> = b.passages.keys().map(String::as_str).collect();

        let shared_anchors: Vec<String> = anchors_a
            .intersection(&anchors_b)
            .map(|s| String::from(*s))
            .collect();
        let only_in_a: Vec<String> = anchors_a
            .difference(&anchors_b)
            .map(|s| String::from(*s))
            .collect();
        let only_in_b: Vec<String> = anchors_b
            .difference(&anchors_a)
            .map(|s| String::from(*s))
            .collect();

        let mut changed_passages = Vec::new();
        for anchor in &shared_anchors {
            if let (Some(pa), Some(pb)) = (a.passages.get(anchor), b.passages.get(anchor))
                && (pa.passage.revision_id != pb.passage.revision_id
                    || pa.passage.body != pb.passage.body
                    || pa.passage.title != pb.passage.title)
            {
                changed_passages.push(PassageDiff {
                    section_anchor: anchor.clone(),
                    revision_a: pa.passage.revision_id.clone(),
                    revision_b: pb.passage.revision_id.clone(),
                    snippet_a: make_snippet(&pa.passage.body, 160),
                    snippet_b: make_snippet(&pb.passage.body, 160),
                });
            }
        }

        Ok(EditionComparison {
            collection_id: cid,
            edition_a: ed_a,
            edition_b: ed_b,
            title_a: a.manifest.title.clone(),
            title_b: b.manifest.title.clone(),
            license_a: a.manifest.license.clone(),
            license_b: b.manifest.license.clone(),
            integrity_a: a.manifest.integrity_sha256_hex.clone(),
            integrity_b: b.manifest.integrity_sha256_hex.clone(),
            shared_anchors,
            only_in_a,
            only_in_b,
            changed_passages,
        })
    }

    /// Re-verifies an existing [`Citation`] against current vault state and caller authority.
    pub fn verify_citation(&self, citation: &Citation, caller: &CallerAuthView) -> CitationStatus {
        if self.revoked_collections.contains(&citation.collection_id) {
            return CitationStatus::MissingSource;
        }
        let key = (citation.collection_id.clone(), citation.edition.clone());
        if let Some(installed) = self.editions.get(&key) {
            if !authorizes_spaces(caller, &installed.manifest.authorized_spaces)
                || !installed.passages.contains_key(&citation.section_anchor)
            {
                return CitationStatus::MissingSource;
            }
            if self.authorized_active_edition_count(&citation.collection_id, caller) >= 2 {
                return CitationStatus::ConflictingEdition;
            }
            return CitationStatus::Current;
        }
        if let Some(tombstone) = self.removed_editions.get(&key)
            && authorizes_spaces(caller, &tombstone.authorized_spaces)
        {
            return CitationStatus::StaleRemoved;
        }
        CitationStatus::MissingSource
    }

    /// Removes one installed edition, reclaiming storage and marking existing citations
    /// to that edition as [`CitationStatus::StaleRemoved`].
    pub fn remove_edition(
        &mut self,
        collection_id: &str,
        edition: &str,
    ) -> Result<usize, VaultError> {
        let cid = validate_id(collection_id)?;
        let ed = validate_id(edition)?;
        let key = (cid.clone(), ed.clone());
        let removed = self.editions.remove(&key).ok_or(VaultError::NotFound)?;
        self.remove_index_for_edition(&cid, &ed);
        self.scrub_cache_for_collection(&cid);
        self.removed_editions.insert(
            key,
            RemovedEditionTombstone {
                authorized_spaces: removed.manifest.authorized_spaces,
            },
        );
        self.recompute_stats();
        Ok(removed.accounted_bytes)
    }

    /// Immediately revokes an entire collection across all editions, indexes, tombstones, and
    /// cached answers so restricted/revoked callers observe zero disclosure.
    pub fn revoke_collection(
        &mut self,
        collection_id: &str,
    ) -> Result<VaultRevocationReport, VaultError> {
        let cid = validate_id(collection_id)?;
        self.revoked_collections.insert(cid.clone());

        let matching_keys: Vec<EditionKey> = self
            .editions
            .keys()
            .filter(|(c, _)| c == &cid)
            .cloned()
            .collect();

        let mut report = VaultRevocationReport::default();
        for key in matching_keys {
            if let Some(ed) = self.editions.remove(&key) {
                report.removed_editions += 1;
                report.removed_passages += ed.passages.len();
                report.freed_bytes += ed.accounted_bytes;
                self.remove_index_for_edition(&key.0, &key.1);
            }
        }
        self.removed_editions.retain(|(c, _), _| c != &cid);
        report.scrubbed_cached_answers = self.scrub_cache_for_collection(&cid);
        self.recompute_stats();
        Ok(report)
    }

    /// Lists manifests strictly visible to `caller` (never exposes unauthorized/revoked collections).
    pub fn list_visible_manifests(&self, caller: &CallerAuthView) -> Vec<&CollectionManifest> {
        self.editions
            .values()
            .filter(|ed| {
                !self
                    .revoked_collections
                    .contains(&ed.manifest.collection_id)
                    && authorizes_spaces(caller, &ed.manifest.authorized_spaces)
            })
            .map(|ed| &ed.manifest)
            .collect()
    }

    /// Counts distinct active collections visible to `caller` (zero hidden count leakage).
    pub fn visible_collection_count(&self, caller: &CallerAuthView) -> usize {
        let mut cids = BTreeSet::new();
        for ed in self.editions.values() {
            if !self
                .revoked_collections
                .contains(&ed.manifest.collection_id)
                && authorizes_spaces(caller, &ed.manifest.authorized_spaces)
            {
                cids.insert(ed.manifest.collection_id.as_str());
            }
        }
        cids.len()
    }

    fn authorized_active_edition_count(
        &self,
        collection_id: &str,
        caller: &CallerAuthView,
    ) -> usize {
        self.editions
            .iter()
            .filter(|((cid, _), ed)| {
                cid == collection_id && authorizes_spaces(caller, &ed.manifest.authorized_spaces)
            })
            .count()
    }

    fn index_passage_tokens(
        &mut self,
        pkey: &PassageKey,
        tokens: &[String],
        trigrams: &BTreeSet<String>,
    ) {
        for tok in tokens {
            self.inverted_terms
                .entry(tok.clone())
                .or_default()
                .insert(pkey.clone());
        }
        for gram in trigrams {
            self.ngram_index
                .entry(gram.clone())
                .or_default()
                .insert(pkey.clone());
        }
    }

    fn remove_index_for_edition(&mut self, collection_id: &str, edition: &str) {
        self.inverted_terms.retain(|_, set| {
            set.retain(|(c, e, _)| !(c == collection_id && e == edition));
            !set.is_empty()
        });
        self.ngram_index.retain(|_, set| {
            set.retain(|(c, e, _)| !(c == collection_id && e == edition));
            !set.is_empty()
        });
    }

    fn scrub_cache_for_collection(&mut self, collection_id: &str) -> usize {
        let before = self.answer_cache.len();
        self.answer_cache
            .retain(|_, entry| !entry.referenced_collections.contains(collection_id));
        before.saturating_sub(self.answer_cache.len())
    }

    fn recompute_stats(&mut self) {
        let mut collections = BTreeSet::new();
        let mut bytes = 0usize;
        let mut passages = 0usize;
        for ed in self.editions.values() {
            collections.insert(ed.manifest.collection_id.as_str());
            bytes = bytes.saturating_add(ed.accounted_bytes);
            passages = passages.saturating_add(ed.passages.len());
        }
        self.metrics.total_storage_bytes = bytes;
        self.metrics.max_storage_bytes = self.config.max_total_bytes;
        self.metrics.active_collection_count = collections.len();
        self.metrics.active_edition_count = self.editions.len();
        self.metrics.active_passage_count = passages;
        self.metrics.network_calls = 0;
        self.metrics.model_calls = 0;
    }
}
