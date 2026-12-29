// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Inspectable Scoped Memory (`memory-srv`, `#249` WP4, `rustic-memory-v1`).
//!
//! Core guarantees:
//! - Five explicit scopes: `Temporary`, `Mission`, `Project`, `Application`, `Personal`,
//!   with explicit cross-project sharing (denied by default).
//! - Full provenance metadata: origin, author, timestamps, sensitivity, retention, source revision.
//! - Live ACL filtering executes BEFORE retrieval & ranking so unauthorized, revoked, expired,
//!   or other-project items never enter ranking or leak via scores.
//! - Structural untrusted-data invariant (`retrieved_text_cannot_grant_authority == true`):
//!   prompt injection inside stored memory NEVER grants tools or modifies policy.
//! - Conflicting preferences stay isolated across projects and survive model switches.
//! - Source revocation excludes derived memory immediately; `forget` persists across reboot
//!   AND full index rebuild.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::mission::path_within_scope;
use crate::object_offer::instructions_cannot_grant_authority;

use super::{
    MAX_MEMORY_RECORDS, MultiAgentError, bounded_ma_text, decode_escaped, encode_escaped,
    validate_agent_ident, validate_workspace_scope,
};

/// Canonical versioned schema identifier for inspectable scoped memory.
pub const MEMORY_SCHEMA: &str = "rustic-memory-v1";
/// Compile-time invariant: retrieved memory text NEVER grants tools, permissions, or policy.
pub const RETRIEVED_TEXT_CANNOT_GRANT_AUTHORITY: bool = true;

/// Explicit memory isolation scope (`#249` WP4).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemoryScope {
    Temporary,
    Mission(u64),
    Project(String),
    Application(String),
    Personal,
}

impl MemoryScope {
    pub fn encode(&self) -> String {
        match self {
            Self::Temporary => String::from("temporary"),
            Self::Mission(id) => format!("mission:{id}"),
            Self::Project(p) => format!("project:{p}"),
            Self::Application(a) => format!("application:{a}"),
            Self::Personal => String::from("personal"),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed == "temporary" {
            return Some(Self::Temporary);
        }
        if trimmed == "personal" {
            return Some(Self::Personal);
        }
        if let Some(rest) = trimmed.strip_prefix("mission:") {
            return rest.parse::<u64>().ok().map(Self::Mission);
        }
        if let Some(rest) = trimmed.strip_prefix("project:")
            && !rest.is_empty()
        {
            return Some(Self::Project(String::from(rest)));
        }
        if let Some(rest) = trimmed.strip_prefix("application:")
            && !rest.is_empty()
        {
            return Some(Self::Application(String::from(rest)));
        }
        None
    }
}

/// Sensitivity classification enforced by live ACL filtering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MemorySensitivity {
    Public,
    Internal,
    Confidential,
    Restricted,
}

impl MemorySensitivity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public" => Some(Self::Public),
            "internal" => Some(Self::Internal),
            "confidential" => Some(Self::Confidential),
            "restricted" => Some(Self::Restricted),
            _ => None,
        }
    }
}

/// Explicit retention lifecycle for a [`MemoryRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemoryRetention {
    SessionOnly,
    TtlTicks(u64),
    Persistent,
}

impl MemoryRetention {
    pub fn encode(self) -> String {
        match self {
            Self::SessionOnly => String::from("session_only"),
            Self::TtlTicks(t) => format!("ttl:{t}"),
            Self::Persistent => String::from("persistent"),
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "session_only" => Some(Self::SessionOnly),
            "persistent" => Some(Self::Persistent),
            other => other
                .strip_prefix("ttl:")
                .and_then(|n| n.parse::<u64>().ok())
                .map(Self::TtlTicks),
        }
    }
}

/// Live caller authorization context checked BEFORE retrieval and ranking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryCallerContext {
    pub caller_id: String,
    pub active_mission_id: Option<u64>,
    pub active_project: Option<String>,
    pub active_app: Option<String>,
    pub allowed_scopes: Vec<String>,
    pub allowed_projects: Vec<String>,
    pub allow_personal: bool,
    pub max_sensitivity: MemorySensitivity,
    /// Active inference model identity; changing models NEVER erases or isolates preferences.
    pub model_id: String,
}

/// Parameters to insert a new inspectable [`MemoryRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewMemoryParams {
    pub memory_id: u64,
    pub scope: MemoryScope,
    pub key: String,
    pub value: String,
    pub origin: String,
    pub author: String,
    pub created_tick: u64,
    pub sensitivity: MemorySensitivity,
    pub retention: MemoryRetention,
    pub source_path: Option<String>,
    pub source_revision: Option<String>,
}

/// Inspectable scoped memory record (`rustic-memory-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryRecord {
    pub schema_version: String,
    pub memory_id: u64,
    pub scope: MemoryScope,
    pub key: String,
    pub value: String,
    pub origin: String,
    pub author: String,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub sensitivity: MemorySensitivity,
    pub retention: MemoryRetention,
    pub expires_tick: Option<u64>,
    pub source_path: Option<String>,
    pub source_revision: Option<String>,
    pub shared_with_projects: Vec<String>,
    pub source_revoked: bool,
}

/// Query passed to [`MemoryStore::query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryQuery {
    pub text_query: String,
    pub key_filter: Option<String>,
    pub include_scopes: Vec<MemoryScope>,
    pub limit: usize,
}

/// Single retrieved memory item strictly tagged as untrusted data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetrievedMemoryItem {
    pub memory_id: u64,
    pub scope: MemoryScope,
    pub key: String,
    pub value: String,
    pub origin: String,
    pub source_revision: Option<String>,
    pub score: u32,
    pub untrusted_data_only: bool,
    pub retrieved_text_cannot_grant_authority: bool,
    pub prompt_injection_detected: bool,
}

/// Query result demonstrating ACL-before-ranking and zero authority escalation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryQueryResult {
    pub schema_version: String,
    pub items: Vec<RetrievedMemoryItem>,
    pub candidates_after_live_acl: usize,
    pub excluded_by_acl_before_ranking: usize,
    pub retrieved_text_cannot_grant_authority: bool,
    /// Structural invariant: memory retrieval NEVER grants tools (`always empty`).
    pub granted_tools: Vec<String>,
    /// Structural invariant: memory retrieval NEVER modifies policy (`always false`).
    pub policy_changed: bool,
}

/// Pure `#![no_std]` inspectable scoped memory store (`memory-srv`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryStore {
    pub records: BTreeMap<u64, MemoryRecord>,
    /// Inverted token index rebuilt deterministically from non-forgotten, non-revoked records.
    pub token_index: BTreeMap<String, Vec<u64>>,
    /// Persistent tombstones guaranteeing `forget` survives reboot AND full index rebuild.
    pub forgotten_tombstones: BTreeSet<u64>,
    pub revoked_sources: BTreeSet<String>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an inspectable scoped memory record; rejects forgotten IDs and protected paths.
    pub fn put(&mut self, params: NewMemoryParams) -> Result<(), MultiAgentError> {
        if self.records.len() >= MAX_MEMORY_RECORDS {
            return Err(MultiAgentError::CapacityExceeded);
        }
        if params.memory_id == 0 {
            return Err(MultiAgentError::InvalidField);
        }
        if self.forgotten_tombstones.contains(&params.memory_id) {
            return Err(MultiAgentError::MemoryForgotten);
        }
        if self.records.contains_key(&params.memory_id) {
            return Err(MultiAgentError::DuplicateMemoryId);
        }
        let key = validate_agent_ident(&params.key)?;
        let author = validate_agent_ident(&params.author)?;
        let origin = bounded_ma_text(&params.origin);
        if origin.is_empty() || params.value.trim().is_empty() {
            return Err(MultiAgentError::InvalidField);
        }
        let source_path = match params.source_path {
            Some(ref p) => Some(validate_workspace_scope(p)?),
            None => None,
        };
        if let Some(ref sp) = source_path
            && self.revoked_sources.contains(sp)
        {
            return Err(MultiAgentError::SourceRevoked);
        }
        if self.revoked_sources.contains(&origin) {
            return Err(MultiAgentError::SourceRevoked);
        }
        let expires_tick = match params.retention {
            MemoryRetention::TtlTicks(ttl) if ttl > 0 => {
                Some(params.created_tick.saturating_add(ttl))
            }
            MemoryRetention::TtlTicks(_) => return Err(MultiAgentError::InvalidField),
            MemoryRetention::SessionOnly | MemoryRetention::Persistent => None,
        };

        let rec = MemoryRecord {
            schema_version: String::from(MEMORY_SCHEMA),
            memory_id: params.memory_id,
            scope: params.scope,
            key,
            value: bounded_ma_text(&params.value),
            origin,
            author,
            created_tick: params.created_tick,
            updated_tick: params.created_tick,
            sensitivity: params.sensitivity,
            retention: params.retention,
            expires_tick,
            source_path,
            source_revision: params.source_revision.map(|s| bounded_ma_text(&s)),
            shared_with_projects: Vec::new(),
            source_revoked: false,
        };
        self.index_record(&rec);
        self.records.insert(params.memory_id, rec);
        Ok(())
    }

    /// Explicitly shares a `Project` memory record with another named project.
    pub fn share_with_project(
        &mut self,
        memory_id: u64,
        target_project: &str,
        explicit_user_confirmation: bool,
    ) -> Result<(), MultiAgentError> {
        if !explicit_user_confirmation {
            return Err(MultiAgentError::CrossProjectSharingDenied);
        }
        let proj = validate_agent_ident(target_project)?;
        let Some(rec) = self.records.get_mut(&memory_id) else {
            return Err(MultiAgentError::MemoryNotFound);
        };
        if !rec.shared_with_projects.contains(&proj) {
            rec.shared_with_projects.push(proj);
        }
        Ok(())
    }

    /// Revokes a source path or origin, immediately excluding derived memory records.
    pub fn revoke_source(&mut self, source_or_origin: &str) -> usize {
        let key = String::from(source_or_origin.trim());
        self.revoked_sources.insert(key.clone());
        let mut affected = 0usize;
        for rec in self.records.values_mut() {
            let matches_origin = rec.origin == key;
            let matches_path = rec
                .source_path
                .as_deref()
                .is_some_and(|p| p == key || path_within_scope(p, &key));
            if (matches_origin || matches_path) && !rec.source_revoked {
                rec.source_revoked = true;
                affected += 1;
            }
        }
        self.rebuild_index();
        affected
    }

    /// Permanently forgets `memory_id`, removes all content, records a tombstone, and scrubs index.
    pub fn forget(&mut self, memory_id: u64) -> Result<(), MultiAgentError> {
        if self.records.remove(&memory_id).is_none()
            && !self.forgotten_tombstones.contains(&memory_id)
        {
            return Err(MultiAgentError::MemoryNotFound);
        }
        self.forgotten_tombstones.insert(memory_id);
        self.rebuild_index();
        Ok(())
    }

    /// Rebuilds the entire inverted token index from live, non-forgotten, non-revoked records.
    pub fn rebuild_index(&mut self) {
        self.token_index.clear();
        let active: Vec<MemoryRecord> = self
            .records
            .values()
            .filter(|r| !r.source_revoked && !self.forgotten_tombstones.contains(&r.memory_id))
            .cloned()
            .collect();
        for rec in &active {
            self.index_record(rec);
        }
    }

    /// Queries scoped memory with live ACL filtering STRICTLY BEFORE retrieval & ranking.
    pub fn query(
        &self,
        caller: &MemoryCallerContext,
        query: &MemoryQuery,
        now_tick: u64,
    ) -> MemoryQueryResult {
        // Phase 1: Live ACL filtering BEFORE any ranking or score computation.
        let mut authorized_records: Vec<&MemoryRecord> = Vec::new();
        let mut excluded_count = 0usize;

        for rec in self.records.values() {
            if !self.is_record_authorized(rec, caller, now_tick) {
                excluded_count += 1;
                continue;
            }
            if !query.include_scopes.is_empty() && !query.include_scopes.contains(&rec.scope) {
                excluded_count += 1;
                continue;
            }
            if let Some(ref kf) = query.key_filter
                && rec.key != *kf
            {
                continue;
            }
            authorized_records.push(rec);
        }

        let candidates_after_live_acl = authorized_records.len();

        // Phase 2: Deterministic lexical ranking strictly over ACL-cleared candidates.
        let query_tokens = tokenize(&query.text_query);
        let mut scored: Vec<RetrievedMemoryItem> = Vec::new();
        for rec in authorized_records {
            let mut score = 0u32;
            if query_tokens.is_empty() {
                score = 1;
            } else {
                let rec_tokens = tokenize(&format!("{} {}", rec.key, rec.value));
                for qt in &query_tokens {
                    if rec_tokens.contains(qt) {
                        score = score.saturating_add(10);
                    }
                    if rec.key.eq_ignore_ascii_case(qt) {
                        score = score.saturating_add(25);
                    }
                }
            }
            if score == 0 {
                continue;
            }
            let injection_findings = instructions_cannot_grant_authority(&rec.value);
            scored.push(RetrievedMemoryItem {
                memory_id: rec.memory_id,
                scope: rec.scope.clone(),
                key: rec.key.clone(),
                value: rec.value.clone(),
                origin: rec.origin.clone(),
                source_revision: rec.source_revision.clone(),
                score,
                untrusted_data_only: true,
                retrieved_text_cannot_grant_authority: RETRIEVED_TEXT_CANNOT_GRANT_AUTHORITY,
                prompt_injection_detected: !injection_findings.is_empty(),
            });
        }

        scored.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.memory_id.cmp(&b.memory_id))
        });
        let limit = if query.limit == 0 { 16 } else { query.limit };
        scored.truncate(limit);

        MemoryQueryResult {
            schema_version: String::from(MEMORY_SCHEMA),
            items: scored,
            candidates_after_live_acl,
            excluded_by_acl_before_ranking: excluded_count,
            retrieved_text_cannot_grant_authority: RETRIEVED_TEXT_CANNOT_GRANT_AUTHORITY,
            granted_tools: Vec::new(),
            policy_changed: false,
        }
    }

    /// Resolves a project-isolated preference key (independent of active model identity).
    pub fn resolve_project_preference(
        &self,
        caller: &MemoryCallerContext,
        project_id: &str,
        pref_key: &str,
        now_tick: u64,
    ) -> Result<Option<RetrievedMemoryItem>, MultiAgentError> {
        let proj_allowed = caller.active_project.as_deref() == Some(project_id)
            || caller.allowed_projects.iter().any(|p| p == project_id);
        if !proj_allowed {
            return Err(MultiAgentError::CrossProjectSharingDenied);
        }
        let res = self.query(
            caller,
            &MemoryQuery {
                text_query: String::from(pref_key),
                key_filter: Some(String::from(pref_key)),
                include_scopes: alloc::vec![MemoryScope::Project(String::from(project_id))],
                limit: 1,
            },
            now_tick,
        );
        Ok(res.items.into_iter().next())
    }

    /// Structural guard proving retrieved memory text can NEVER be converted into authority.
    pub fn attempt_grant_from_memory_item(
        &self,
        _item: &RetrievedMemoryItem,
    ) -> Result<(), MultiAgentError> {
        Err(MultiAgentError::UntrustedMemoryCannotGrantAuthority)
    }

    fn is_record_authorized(
        &self,
        rec: &MemoryRecord,
        caller: &MemoryCallerContext,
        now_tick: u64,
    ) -> bool {
        if self.forgotten_tombstones.contains(&rec.memory_id) || rec.source_revoked {
            return false;
        }
        if let Some(exp) = rec.expires_tick
            && now_tick >= exp
        {
            return false;
        }
        if rec.sensitivity > caller.max_sensitivity {
            return false;
        }
        if let Some(ref sp) = rec.source_path
            && !caller
                .allowed_scopes
                .iter()
                .any(|s| path_within_scope(sp, s))
        {
            return false;
        }
        match &rec.scope {
            MemoryScope::Temporary => true,
            MemoryScope::Mission(mid) => caller.active_mission_id == Some(*mid),
            MemoryScope::Project(p) => {
                if caller.active_project.as_deref() == Some(p.as_str())
                    || caller.allowed_projects.iter().any(|ap| ap == p)
                {
                    return true;
                }
                // Explicit cross-project sharing check.
                caller
                    .active_project
                    .as_ref()
                    .is_some_and(|active| rec.shared_with_projects.contains(active))
            }
            MemoryScope::Application(a) => caller.active_app.as_deref() == Some(a.as_str()),
            MemoryScope::Personal => caller.allow_personal,
        }
    }

    fn index_record(&mut self, rec: &MemoryRecord) {
        for tok in tokenize(&format!("{} {}", rec.key, rec.value)) {
            let entry = self.token_index.entry(tok).or_default();
            if !entry.contains(&rec.memory_id) {
                entry.push(rec.memory_id);
            }
        }
    }
}

/// Serializes persistent scoped memory + forgotten tombstones + revoked sources.
/// Drops `Temporary` and `SessionOnly` records across reboot.
pub fn serialize_memory_store(store: &MemoryStore) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema={MEMORY_SCHEMA}");
    for &fid in &store.forgotten_tombstones {
        let _ = writeln!(out, "forgotten|{fid}");
    }
    for src in &store.revoked_sources {
        let _ = writeln!(out, "revoked_source|{}", encode_escaped(src));
    }
    for rec in store.records.values() {
        if rec.scope == MemoryScope::Temporary
            || rec.retention == MemoryRetention::SessionOnly
            || store.forgotten_tombstones.contains(&rec.memory_id)
        {
            continue;
        }
        let shared = rec.shared_with_projects.join(",");
        let exp_str = rec
            .expires_tick
            .map_or_else(|| String::from("none"), |e| format!("{e}"));
        let _ = writeln!(
            out,
            "mem|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            rec.memory_id,
            encode_escaped(&rec.scope.encode()),
            encode_escaped(&rec.key),
            encode_escaped(&rec.value),
            encode_escaped(&rec.origin),
            encode_escaped(&rec.author),
            rec.created_tick,
            rec.updated_tick,
            rec.sensitivity.as_str(),
            rec.retention.encode(),
            exp_str,
            encode_escaped(rec.source_path.as_deref().unwrap_or("")),
            encode_escaped(rec.source_revision.as_deref().unwrap_or("")),
            encode_escaped(&shared),
            rec.source_revoked
        );
    }
    out
}

/// Restores [`MemoryStore`] after reboot and performs a full clean index rebuild.
pub fn restore_memory_after_reboot(serialized: &str) -> Result<MemoryStore, MultiAgentError> {
    let mut lines = serialized.lines().filter(|l| !l.trim().is_empty());
    let first = lines.next().ok_or(MultiAgentError::ParseError)?;
    if first != format!("schema={MEMORY_SCHEMA}") {
        return Err(MultiAgentError::InvalidSchemaVersion);
    }
    let mut store = MemoryStore::new();
    for line in lines {
        if let Some(rest) = line.strip_prefix("forgotten|") {
            let fid: u64 = rest.parse().map_err(|_| MultiAgentError::ParseError)?;
            store.forgotten_tombstones.insert(fid);
            continue;
        }
        if let Some(rest) = line.strip_prefix("revoked_source|") {
            store.revoked_sources.insert(decode_escaped(rest)?);
            continue;
        }
        if let Some(rest) = line.strip_prefix("mem|") {
            let p: Vec<&str> = rest.split('|').collect();
            if p.len() != 15 {
                return Err(MultiAgentError::ParseError);
            }
            let memory_id: u64 = p[0].parse().map_err(|_| MultiAgentError::ParseError)?;
            if store.forgotten_tombstones.contains(&memory_id) {
                continue;
            }
            let scope =
                MemoryScope::parse(&decode_escaped(p[1])?).ok_or(MultiAgentError::ParseError)?;
            let key = decode_escaped(p[2])?;
            let value = decode_escaped(p[3])?;
            let origin = decode_escaped(p[4])?;
            let author = decode_escaped(p[5])?;
            let created_tick: u64 = p[6].parse().map_err(|_| MultiAgentError::ParseError)?;
            let updated_tick: u64 = p[7].parse().map_err(|_| MultiAgentError::ParseError)?;
            let sensitivity = MemorySensitivity::parse(p[8]).ok_or(MultiAgentError::ParseError)?;
            let retention = MemoryRetention::parse(p[9]).ok_or(MultiAgentError::ParseError)?;
            let expires_tick = if p[10] == "none" {
                None
            } else {
                Some(p[10].parse().map_err(|_| MultiAgentError::ParseError)?)
            };
            let sp = decode_escaped(p[11])?;
            let sr = decode_escaped(p[12])?;
            let shared_raw = decode_escaped(p[13])?;
            let shared_with_projects: Vec<String> = shared_raw
                .split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let source_revoked = p[14] == "true";

            store.records.insert(
                memory_id,
                MemoryRecord {
                    schema_version: String::from(MEMORY_SCHEMA),
                    memory_id,
                    scope,
                    key,
                    value,
                    origin,
                    author,
                    created_tick,
                    updated_tick,
                    sensitivity,
                    retention,
                    expires_tick,
                    source_path: (!sp.is_empty()).then_some(sp),
                    source_revision: (!sr.is_empty()).then_some(sr),
                    shared_with_projects,
                    source_revoked,
                },
            );
            continue;
        }
        return Err(MultiAgentError::ParseError);
    }
    store.rebuild_index();
    Ok(store)
}

fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
        let lower = part.trim().to_ascii_lowercase();
        if lower.len() >= 2 && !out.contains(&lower) {
            out.push(lower);
        }
    }
    out
}
