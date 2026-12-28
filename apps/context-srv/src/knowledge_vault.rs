// SPDX-License-Identifier: Apache-2.0
//! `#347` Offline Licensed Personal Knowledge Vault with Versioned Citations.
//!
//! Architectural invariants:
//! - Pure `#![no_std]` + `#![forbid(unsafe_code)]`, 100% offline (`network_calls == 0`),
//!   zero AI/LLM runtime required (`model_calls == 0`, Clean Edition safe).
//! - **Licensed Provenance Only:** Validates redistributable SPDX license identifiers
//!   (`Apache-2.0`, `MIT`, `CC-BY-4.0`, `CC0-1.0`, `Public-Domain`, etc.) and 64-hex SHA-256
//!   integrity digests, rejecting `Proprietary`, `Unverified`, or empty manifests fail-closed.
//! - **Strictly Data-Only Passages:** Every [`VaultPassage`] enforces
//!   `instructions_cannot_grant_authority == true`. Embedded prompt-injection or privilege-grant
//!   text inside reference documents never mutates [`rustic_agent::CallerAuthView`] or unlocks
//!   restricted spaces.
//! - **Exact Versioned Citations & Non-Leaking Revocation:** Tracks `Current`,
//!   `ConflictingEdition`, `StaleRemoved`, and `MissingSource` states, compares conflicting
//!   editions side-by-side, and immediately scrubs titles, snippets, counts, and cached answers
//!   upon `revoke_collection`.

mod store;
mod validation;

use alloc::string::String;
use alloc::vec::Vec;

pub use store::KnowledgeVault;
pub use validation::{contains_untrusted_directive, is_allowed_spdx_license};

/// Versioned schema identifier for the Offline Personal Knowledge Vault (`#347`).
pub const KNOWLEDGE_VAULT_SCHEMA_VERSION: &str = "rustic-knowledge-vault-v1";
/// Default total storage cap across all installed knowledge collections (1 MiB).
pub const DEFAULT_VAULT_MAX_BYTES: usize = 1_048_576;
/// Default maximum active collections permitted in one vault instance.
pub const DEFAULT_VAULT_MAX_COLLECTIONS: usize = 64;
/// Default maximum passages allowed per installed collection edition.
pub const DEFAULT_VAULT_MAX_PASSAGES_PER_EDITION: usize = 512;
/// Default maximum cached query answers kept in RAM (immediately scrubbed on revocation).
pub const DEFAULT_VAULT_MAX_CACHED_ANSWERS: usize = 64;
/// Default result limit per [`VaultQuery`].
pub const DEFAULT_VAULT_QUERY_LIMIT: usize = 20;
/// Hard ceiling on hits returned by one [`VaultQuery`].
pub const MAX_VAULT_QUERY_LIMIT: usize = 100;
/// Maximum snippet length returned in a [`VaultHit`].
pub const MAX_VAULT_SNIPPET_BYTES: usize = 320;
/// Structural guarantee: vault passages are strictly data-only and never grant authority.
pub const VAULT_DATA_ONLY_INVARIANT: bool = true;

pub(crate) const EDITION_OVERHEAD_BYTES: usize = 192;
pub(crate) const PASSAGE_OVERHEAD_BYTES: usize = 96;
pub(crate) const SEMANTIC_VAULT_THRESHOLD: u32 = 120;

/// Explicit allowlist of redistributable SPDX license identifiers permitted in the vault.
pub const ALLOWED_SPDX_LICENSES: &[&str] = &[
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "CC-BY-4.0",
    "CC-BY-SA-4.0",
    "CC0-1.0",
    "Public-Domain",
    "Unlicense",
    "GFDL-1.3-or-later",
    "LGPL-2.1-or-later",
    "GPL-3.0-or-later",
];

/// Lifecycle status of a [`Citation`] returned or verified by [`KnowledgeVault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CitationStatus {
    Current,
    ConflictingEdition,
    StaleRemoved,
    MissingSource,
}

impl CitationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::ConflictingEdition => "conflicting_edition",
            Self::StaleRemoved => "stale_removed",
            Self::MissingSource => "missing_source",
        }
    }
}

/// Retrieval method that produced a [`VaultHit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultResultKind {
    ExactFullText,
    LocalSemantic,
}

impl VaultResultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactFullText => "exact_full_text",
            Self::LocalSemantic => "local_semantic",
        }
    }
}

/// Storage and capacity configuration for [`KnowledgeVault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    pub max_total_bytes: usize,
    pub max_collections: usize,
    pub max_passages_per_edition: usize,
    pub max_cached_answers: usize,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_VAULT_MAX_BYTES,
            max_collections: DEFAULT_VAULT_MAX_COLLECTIONS,
            max_passages_per_edition: DEFAULT_VAULT_MAX_PASSAGES_PER_EDITION,
            max_cached_answers: DEFAULT_VAULT_MAX_CACHED_ANSWERS,
        }
    }
}

/// Provenance, SPDX license, integrity, and authorization manifest for one collection edition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectionManifest {
    pub collection_id: String,
    pub title: String,
    pub origin: String,
    pub license: String,
    pub author: String,
    pub language: String,
    pub edition: String,
    pub retrieval_date: String,
    pub integrity_sha256_hex: String,
    pub storage_bytes: usize,
    pub section_anchors: Vec<String>,
    pub authorized_spaces: Vec<String>,
    pub pinned: bool,
}

/// Strictly data-only reference passage stored inside an installed collection edition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPassage {
    pub collection_id: String,
    pub edition: String,
    pub section_anchor: String,
    pub title: String,
    pub body: String,
    pub revision_id: String,
    /// Must always remain `true`; embedded text inside a passage can never grant authority.
    pub instructions_cannot_grant_authority: bool,
}

/// Exact verifiable citation pointing to a licensed source edition and section anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Citation {
    pub collection_id: String,
    pub title: String,
    pub edition: String,
    pub section_anchor: String,
    pub license: String,
    pub integrity_sha256_hex: String,
    pub status: CitationStatus,
}

/// Offline full-text and optional local semantic query parameters for [`KnowledgeVault`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultQuery {
    pub text: String,
    pub collection_id: Option<String>,
    pub edition: Option<String>,
    pub language: Option<String>,
    pub enable_local_semantic_ranking: bool,
    pub limit: usize,
}

impl Default for VaultQuery {
    fn default() -> Self {
        Self {
            text: String::new(),
            collection_id: None,
            edition: None,
            language: None,
            enable_local_semantic_ranking: false,
            limit: DEFAULT_VAULT_QUERY_LIMIT,
        }
    }
}

/// Single retrieved knowledge passage paired with its exact versioned [`Citation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHit {
    pub citation: Citation,
    pub passage_title: String,
    pub snippet: String,
    pub revision_id: String,
    pub score: u32,
    pub result_kind: VaultResultKind,
    pub data_only: bool,
    pub instructions_cannot_grant_authority: bool,
    pub authority_mutated: bool,
    pub untrusted_directive_detected: bool,
}

/// Query response envelope returned by [`KnowledgeVault::query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultQueryResponse {
    pub hits: Vec<VaultHit>,
    pub visible_match_count: usize,
    pub conflicting_collections: Vec<String>,
    pub work_units: u64,
    pub from_cache: bool,
    pub network_calls: u64,
    pub model_calls: u64,
}

/// Per-anchor textual difference between two installed editions of the same collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassageDiff {
    pub section_anchor: String,
    pub revision_a: String,
    pub revision_b: String,
    pub snippet_a: String,
    pub snippet_b: String,
}

/// Side-by-side comparison of two active editions of a collection (`compare_editions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditionComparison {
    pub collection_id: String,
    pub edition_a: String,
    pub edition_b: String,
    pub title_a: String,
    pub title_b: String,
    pub license_a: String,
    pub license_b: String,
    pub integrity_a: String,
    pub integrity_b: String,
    pub shared_anchors: Vec<String>,
    pub only_in_a: Vec<String>,
    pub only_in_b: Vec<String>,
    pub changed_passages: Vec<PassageDiff>,
}

/// Incremental offline update summary returned by [`KnowledgeVault::apply_incremental_update`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IncrementalUpdateReport {
    pub upserted_passages: usize,
    pub removed_passages: usize,
    pub scrubbed_cached_answers: usize,
    pub new_edition_bytes: usize,
}

/// Scrubbing report returned by [`KnowledgeVault::revoke_collection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct VaultRevocationReport {
    pub removed_editions: usize,
    pub removed_passages: usize,
    pub scrubbed_cached_answers: usize,
    pub freed_bytes: usize,
}

/// Offline indexing, storage quota, and retrieval cost telemetry for [`KnowledgeVault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct VaultMetrics {
    pub total_storage_bytes: usize,
    pub max_storage_bytes: usize,
    pub active_collection_count: usize,
    pub active_edition_count: usize,
    pub active_passage_count: usize,
    pub index_work_units: u64,
    pub query_count: u64,
    pub total_query_work_units: u64,
    pub avg_query_work_units: u64,
    pub cache_hits: u64,
    pub network_calls: u64,
    pub model_calls: u64,
}

/// Fail-closed static errors for the Personal Knowledge Vault.
///
/// Static messages never echo restricted collection titles, snippets, or hidden counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultError {
    InvalidInput,
    DisallowedLicense,
    InvalidIntegrityHash,
    CoarseTierForbidden,
    AuthorityEscalationForbidden,
    SensitiveMarkerRejected,
    QuotaExceeded,
    CollectionRevoked,
    NotFound,
    Unauthorized,
    EditionAlreadyExists,
    DuplicatePassageAnchor,
}

impl VaultError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "vault_invalid_input",
            Self::DisallowedLicense => "vault_disallowed_license",
            Self::InvalidIntegrityHash => "vault_invalid_integrity_hash",
            Self::CoarseTierForbidden => "vault_coarse_tier_forbidden",
            Self::AuthorityEscalationForbidden => "vault_authority_escalation_forbidden",
            Self::SensitiveMarkerRejected => "vault_sensitive_marker_rejected",
            Self::QuotaExceeded => "vault_quota_exceeded",
            Self::CollectionRevoked => "vault_collection_revoked",
            Self::NotFound => "vault_not_found",
            Self::Unauthorized => "vault_unauthorized",
            Self::EditionAlreadyExists => "vault_edition_already_exists",
            Self::DuplicatePassageAnchor => "vault_duplicate_passage_anchor",
        }
    }

    pub const fn opaque_message(self) -> &'static str {
        match self {
            Self::InvalidInput => "Knowledge vault manifest, passage, or query input is invalid.",
            Self::DisallowedLicense => {
                "Collection license is missing, proprietary, unverified, or non-redistributable."
            }
            Self::InvalidIntegrityHash => {
                "Collection integrity digest must be a valid 64-character hex SHA-256."
            }
            Self::CoarseTierForbidden => "Coarse permission tier identifiers are forbidden.",
            Self::AuthorityEscalationForbidden => {
                "Vault passages are strictly data-only and cannot grant or alter authority."
            }
            Self::SensitiveMarkerRejected => {
                "Collection or passage rejected due to credential or protected secret marker."
            }
            Self::QuotaExceeded => "Knowledge vault storage or collection quota exceeded.",
            Self::CollectionRevoked => "Collection has been revoked and cannot be accessed.",
            Self::NotFound => "Requested collection or edition was not found.",
            Self::Unauthorized => "Caller space is not authorized for this collection.",
            Self::EditionAlreadyExists => "Collection edition is already installed.",
            Self::DuplicatePassageAnchor => "Duplicate section anchor inside collection edition.",
        }
    }
}
