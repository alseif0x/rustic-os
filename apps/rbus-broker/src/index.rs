// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` live workspace full-text / semantic relevance indexer (`index` service).
//!
//! Incrementally tracks UTF-8 workspace documents across `vfs.write`, `vfs.unlink`,
//! `mission.merge`, and `snap.rollback` commits while strictly refusing to ever index
//! encrypted `/vault` paths or `/var/vault.rfsenc` ciphertext containers.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::mission::path_within_scope;

/// Maximum indexed documents retained in memory.
pub const MAX_INDEXED_DOCS: usize = 128;
/// Maximum file size indexed per document (32 KiB).
pub const MAX_DOC_BYTES: usize = 32_768;
/// Maximum distinct normalized tokens retained per document.
pub const MAX_TOKENS_PER_DOC: usize = 256;
/// Maximum search results returned per query.
pub const MAX_SEARCH_LIMIT: usize = 32;
/// Maximum UTF-8 snippet length in search hits.
const MAX_SNIPPET_CHARS: usize = 96;

#[derive(Clone, Debug)]
struct IndexedDoc {
    path: String,
    bytes: usize,
    terms: BTreeMap<String, u32>,
    lines: Vec<String>,
}

/// Ranked search result returned by `index.search`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchHit {
    pub path: String,
    pub score: u64,
    pub line: u64,
    pub snippet: String,
    pub bytes: usize,
}

/// Summary statistics returned by `index.stats`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexStats {
    pub docs: usize,
    pub terms: usize,
    pub revisions: u64,
    pub excluded_vault: bool,
}

/// Returns `true` iff `path` is permitted to enter the plaintext search index.
///
/// Security invariant: `/vault`, `/vault/...`, `/var/vault.rfsenc`,
/// `/var/wifi-system.rfsenc`, and `/var/wifi-system.key` are ALWAYS excluded so
/// encrypted vault secrets and pre-login Wi-Fi sealing material can never leak into
/// search results even while unlocked.
pub fn is_indexable_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    if path == "/vault" || path.starts_with("/vault/") {
        return false;
    }
    if path == "/var/vault.rfsenc"
        || path == "/var/wifi-system.rfsenc"
        || path == "/var/wifi-system.key"
        || path == "/var/audit.log"
        || path.starts_with("/var/log/rbus-audit")
    {
        return false;
    }
    if path.starts_with("/bin/") || path.starts_with("/etc/pkg/") || path.starts_with("/etc/ssl/") {
        return false;
    }
    true
}

/// Extracts lowercase alphanumeric/UTF-8 word tokens from `text`.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lower in ch.to_lowercase() {
                current.push(lower);
            }
        } else if !current.is_empty() {
            if current.len() >= 2 {
                tokens.push(core::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if current.len() >= 2 {
        tokens.push(current);
    }
    tokens
}

/// Bounded in-memory inverted workspace search index with TF-IDF-style scoring.
#[derive(Default)]
pub struct WorkspaceIndex {
    docs: BTreeMap<String, IndexedDoc>,
    revisions: u64,
}

impl WorkspaceIndex {
    pub const fn new() -> Self {
        Self {
            docs: BTreeMap::new(),
            revisions: 0,
        }
    }

    /// Clears all indexed documents (e.g., before a full rebuild or after rollback).
    pub fn clear(&mut self) {
        self.docs.clear();
        self.revisions = self.revisions.saturating_add(1);
    }

    /// Removes a single document from the index if present.
    pub fn remove(&mut self, path: &str) {
        if self.docs.remove(path).is_some() {
            self.revisions = self.revisions.saturating_add(1);
        }
    }

    /// Upserts a UTF-8 file into the index unless excluded by privacy or size bounds.
    ///
    /// Returns `true` if the document was indexed, `false` if skipped/excluded.
    pub fn upsert(&mut self, path: &str, raw_bytes: &[u8]) -> bool {
        if !is_indexable_path(path) {
            self.docs.remove(path);
            return false;
        }
        if raw_bytes.len() > MAX_DOC_BYTES {
            self.docs.remove(path);
            return false;
        }
        let Ok(text) = core::str::from_utf8(raw_bytes) else {
            self.docs.remove(path);
            return false;
        };
        if text.bytes().any(|b| b == 0) {
            self.docs.remove(path);
            return false;
        }
        if !self.docs.contains_key(path) && self.docs.len() >= MAX_INDEXED_DOCS {
            return false;
        }

        let mut terms: BTreeMap<String, u32> = BTreeMap::new();
        for tok in tokenize(text) {
            if let Some(count) = terms.get_mut(&tok) {
                *count = count.saturating_add(1);
            } else if terms.len() < MAX_TOKENS_PER_DOC {
                terms.insert(tok, 1);
            }
        }
        let mut lines = Vec::new();
        for line in text.lines().take(128) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let clipped: String = trimmed.chars().take(MAX_SNIPPET_CHARS).collect();
                lines.push(clipped);
            } else {
                lines.push(String::new());
            }
        }
        self.docs.insert(
            String::from(path),
            IndexedDoc {
                path: String::from(path),
                bytes: raw_bytes.len(),
                terms,
                lines,
            },
        );
        self.revisions = self.revisions.saturating_add(1);
        true
    }

    /// Searches indexed documents strictly confined to `scope_prefix`, returning
    /// relevance-ranked hits with matching line number and snippet.
    pub fn search(&self, query: &str, scope_prefix: &str, limit: usize) -> Vec<SearchHit> {
        let q_tokens = tokenize(query);
        if q_tokens.is_empty() {
            return Vec::new();
        }
        let max_hits = limit.clamp(1, MAX_SEARCH_LIMIT);
        let total_docs = self.docs.len().max(1) as u64;

        // Precompute document frequency for each query token.
        let mut df_map: BTreeMap<&str, u64> = BTreeMap::new();
        for qt in &q_tokens {
            if df_map.contains_key(qt.as_str()) {
                continue;
            }
            let df = self
                .docs
                .values()
                .filter(|doc| {
                    doc.terms.contains_key(qt.as_str())
                        || doc.terms.keys().any(|k| k.starts_with(qt.as_str()))
                })
                .count() as u64;
            df_map.insert(qt.as_str(), df.max(1));
        }

        let mut hits = Vec::new();
        for doc in self.docs.values() {
            if !path_within_scope(&doc.path, scope_prefix) {
                continue;
            }
            let mut score: u64 = 0;
            let mut matched_terms: u64 = 0;
            let path_lower = doc.path.to_lowercase();

            for qt in &q_tokens {
                let df = *df_map.get(qt.as_str()).unwrap_or(&1);
                // Integer IDF weight scaled by 10x: rare terms weigh significantly more.
                let idf = 10 + (total_docs * 10) / df;
                if let Some(&tf) = doc.terms.get(qt.as_str()) {
                    let tf_capped = u64::from(tf.min(8));
                    score = score.saturating_add(tf_capped.saturating_mul(idf));
                    matched_terms += 1;
                } else if doc.terms.keys().any(|k| k.starts_with(qt.as_str())) {
                    score = score.saturating_add(idf / 2);
                    matched_terms += 1;
                }
                if path_lower.contains(qt.as_str()) {
                    score = score.saturating_add(25);
                    if matched_terms == 0 {
                        matched_terms += 1;
                    }
                }
            }

            if score == 0 {
                continue;
            }
            // Bonus when multiple query terms match the same document.
            if matched_terms > 1 {
                score = score.saturating_add(matched_terms * 15);
            }

            let (line_no, snippet) = best_snippet(&doc.lines, &q_tokens);
            hits.push(SearchHit {
                path: doc.path.clone(),
                score,
                line: line_no,
                snippet,
                bytes: doc.bytes,
            });
        }

        hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
        hits.truncate(max_hits);
        hits
    }

    /// Returns current document count, unique term count, revision counter, and vault exclusion flag.
    pub fn stats(&self) -> IndexStats {
        let mut unique = BTreeMap::<&str, ()>::new();
        for doc in self.docs.values() {
            for k in doc.terms.keys() {
                unique.insert(k.as_str(), ());
            }
        }
        IndexStats {
            docs: self.docs.len(),
            terms: unique.len(),
            revisions: self.revisions,
            excluded_vault: true,
        }
    }
}

fn best_snippet(lines: &[String], q_tokens: &[String]) -> (u64, String) {
    let mut best_line = 1u64;
    let mut best_matches = 0usize;
    let mut best_text = lines.first().cloned().unwrap_or_default();

    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_lowercase();
        let matches = q_tokens
            .iter()
            .filter(|qt| lower.contains(qt.as_str()))
            .count();
        if matches > best_matches {
            best_matches = matches;
            best_line = (idx as u64) + 1;
            best_text = line.clone();
        }
    }
    (best_line, best_text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_relevant_documents_and_enforces_scope_and_vault_privacy() {
        let mut idx = WorkspaceIndex::new();
        assert!(idx.upsert(
            "/work/alpha/plan.txt",
            b"RusticOS CoW snapshot branch architecture\nSecond line mentions quantum.\n"
        ));
        assert!(idx.upsert(
            "/work/beta/notes.txt",
            b"General desktop notes with quantum coffee.\n"
        ));
        // /vault and sealed system Wi-Fi credential store MUST NEVER be indexed.
        assert!(!idx.upsert("/vault/secret.txt", b"top secret vault passphrase quantum"));
        assert!(!idx.upsert("/var/vault.rfsenc", b"quantum ciphertext"));
        assert!(!idx.upsert("/var/wifi-system.rfsenc", b"quantum wifi sealed"));
        assert!(!idx.upsert("/var/wifi-system.key", b"quantum wifi key"));

        let all_hits = idx.search("quantum branch", "/work", 10);
        assert_eq!(all_hits.len(), 2);
        // alpha/plan.txt matches both terms and ranks #1.
        assert_eq!(all_hits[0].path, "/work/alpha/plan.txt");
        assert!(all_hits[0].score > all_hits[1].score);

        // Scope confinement: /work/alpha never leaks /work/beta.
        let alpha_only = idx.search("coffee", "/work/alpha", 10);
        assert!(alpha_only.is_empty());

        // Vault content never appears anywhere.
        assert!(idx.search("passphrase", "/", 10).is_empty());
        let stats = idx.stats();
        assert_eq!(stats.docs, 2);
        assert!(stats.excluded_vault);

        idx.remove("/work/beta/notes.txt");
        assert!(idx.search("coffee", "/work", 10).is_empty());
    }
}
