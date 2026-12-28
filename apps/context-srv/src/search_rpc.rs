// SPDX-License-Identifier: Apache-2.0
//! Standalone `RBus` schema descriptors and RPC dispatcher for `#256` Faceted/Temporal Search
//! and `#347` Offline Licensed Personal Knowledge Vault.
//!
//! Designed so `service.rs` wires `search_and_vault_action_descs()` into `context-engine`'s
//! `ServiceDesc` and delegates matching actions to [`SearchVaultRuntime::handle_action`].

mod schema;

use alloc::string::String;
use alloc::vec;

use rustic_agent::{CallerAuthView, path_within_scope};
use rustic_rbus::{CallRequest, CallResponse, RBusError, Value, normalize_workspace_path};

pub use schema::search_and_vault_action_descs;

use schema::{
    RpcResult, caller_can_revoke_scope, encode_edition_comparison, encode_search_hit,
    encode_str_list, encode_vault_hit, err_rpc, kv, map_search_err, map_vault_err, opt_bool,
    opt_i16, opt_str, opt_string_list, opt_u64, parse_vault_passages, req_bool, req_str,
    search_rpc_err, sv, vault_rpc_err,
};

use crate::knowledge_vault::{
    CollectionManifest, KNOWLEDGE_VAULT_SCHEMA_VERSION, KnowledgeVault, VaultConfig, VaultQuery,
};
use crate::search::{
    DEFAULT_SEARCH_LIMIT, IndexedDocument, PauseReason, SEARCH_INDEX_SCHEMA_VERSION, SearchConfig,
    SearchIndex, SearchQuery, TestStatus,
};

/// Standalone runtime hosting [`SearchIndex`] and [`KnowledgeVault`] for `context-srv` RPC dispatch.
#[derive(Clone, Debug, Default)]
pub struct SearchVaultRuntime {
    pub search: SearchIndex,
    pub vault: KnowledgeVault,
}

impl SearchVaultRuntime {
    /// Creates a runtime with default search and knowledge-vault resource bounds.
    pub fn new() -> Self {
        Self {
            search: SearchIndex::new(),
            vault: KnowledgeVault::new(),
        }
    }

    /// Creates a runtime with custom validated search and knowledge-vault configurations.
    pub fn with_configs(
        search_cfg: SearchConfig,
        vault_cfg: VaultConfig,
    ) -> Result<Self, RBusError> {
        let search = SearchIndex::with_config(search_cfg).map_err(map_search_err)?;
        let vault = KnowledgeVault::with_config(vault_cfg).map_err(map_vault_err)?;
        Ok(Self { search, vault })
    }

    /// Dispatches one of the 11 search/vault RBus actions, returning `None` for unrelated actions.
    pub fn handle_action(
        &mut self,
        action: &str,
        req: &CallRequest,
        caller_space: &str,
        authorized_scopes: &[String],
        is_admin: bool,
        tick: u64,
    ) -> Option<CallResponse> {
        let caller = if is_admin {
            CallerAuthView::admin(caller_space, authorized_scopes.to_vec())
        } else {
            CallerAuthView::scoped(caller_space, authorized_scopes.to_vec())
        };

        let result = match action {
            "search_index_doc" => self.exec_search_index_doc(req, &caller, tick),
            "search_query" => self.exec_search_query(req, &caller),
            "search_forget" => self.exec_search_forget(req, &caller),
            "search_revoke_source" => self.exec_search_revoke_source(req, &caller),
            "search_rebuild" => self.exec_search_rebuild(&caller),
            "search_pause" => self.exec_search_pause(req),
            "vault_install_collection" => self.exec_vault_install_collection(req, &caller),
            "vault_query" => self.exec_vault_query(req, &caller),
            "vault_compare_editions" => self.exec_vault_compare_editions(req, &caller),
            "vault_remove_edition" => self.exec_vault_remove_edition(req, &caller),
            "vault_revoke_collection" => self.exec_vault_revoke_collection(req, &caller),
            _ => return None,
        };

        Some(match result {
            Ok(payload) => CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 0,
            },
            Err((err, code, msg)) => CallResponse {
                status: Err(err),
                new_version: None,
                payload: Value::Map(vec![kv("error_code", sv(code)), kv("message", sv(msg))]),
                audit_seq: 0,
            },
        })
    }

    fn exec_search_index_doc(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> RpcResult {
        let doc_id = req_str(req, "doc_id")?;
        let project_id = req_str(req, "project_id")?;
        let app_id = req_str(req, "app_id")?;
        let path = req_str(req, "path")?;
        let title = req_str(req, "title")?;
        let revision = req_str(req, "revision")?;
        let excerpt_text = req_str(req, "excerpt_text")?;
        let provenance_ref = req_str(req, "provenance_ref")?;

        let space_id = match opt_str(req, "space_id")? {
            Some(requested) => {
                if !caller.is_admin && requested != caller.space_id {
                    return err_rpc(
                        RBusError::Denied,
                        "search_space_mismatch",
                        "Caller cannot index into another space.",
                    );
                }
                String::from(requested)
            }
            None => caller.space_id.clone(),
        };

        if !caller.is_admin {
            let norm = normalize_workspace_path(path).map_err(|_| {
                (
                    RBusError::Invalid,
                    "search_invalid_path",
                    "Document path failed canonical validation.",
                )
            })?;
            let allowed = caller.authorized_scopes.iter().any(|raw| {
                normalize_workspace_path(raw)
                    .ok()
                    .is_some_and(|scope| scope != "/" && path_within_scope(&norm, &scope))
            });
            if !allowed {
                return err_rpc(
                    RBusError::Denied,
                    "search_scope_denied",
                    "Caller is not authorized to index this path.",
                );
            }
        }

        let status_raw = opt_str(req, "verified_test_status")?.unwrap_or("unverified");
        let verified_test_status = TestStatus::parse(status_raw).ok_or((
            RBusError::Invalid,
            "search_invalid_test_status",
            "Unknown verified_test_status value.",
        ))?;
        let timestamp_secs = opt_u64(req, "timestamp_secs")?.unwrap_or(tick);
        let tz_offset_mins = opt_i16(req, "tz_offset_mins")?.unwrap_or(0);
        let terms = opt_string_list(req, "terms")?;

        let doc = IndexedDocument {
            doc_id: String::from(doc_id),
            space_id: space_id.clone(),
            project_id: String::from(project_id),
            app_id: String::from(app_id),
            path: String::from(path),
            title: String::from(title),
            revision: String::from(revision),
            verified_test_status,
            timestamp_secs,
            tz_offset_mins,
            excerpt_text: String::from(excerpt_text),
            terms,
            provenance_ref: String::from(provenance_ref),
        };
        self.search.index_document(doc).map_err(search_rpc_err)?;

        Ok(Value::Map(vec![
            kv("schema_version", sv(SEARCH_INDEX_SCHEMA_VERSION)),
            kv("doc_id", sv(doc_id)),
            kv("space_id", sv(&space_id)),
            kv("revision", sv(revision)),
            kv("indexed", Value::Bool(true)),
            kv(
                "visible_doc_count",
                Value::U64(self.search.visible_doc_count(caller) as u64),
            ),
        ]))
    }

    fn exec_search_query(&mut self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        let query = SearchQuery {
            text: opt_str(req, "text")?.map(String::from),
            app_id: opt_str(req, "app_id")?.map(String::from),
            project_id: opt_str(req, "project_id")?.map(String::from),
            revision: opt_str(req, "revision")?.map(String::from),
            verified_only: opt_bool(req, "verified_only")?.unwrap_or(false),
            time_start_secs: opt_u64(req, "time_start_secs")?,
            time_end_secs: opt_u64(req, "time_end_secs")?,
            ambiguous_date_hint: opt_str(req, "ambiguous_date_hint")?.map(String::from),
            enable_local_semantic_ranking: opt_bool(req, "enable_local_semantic_ranking")?
                .unwrap_or(false),
            limit: opt_u64(req, "limit")?
                .map(|n| n as usize)
                .unwrap_or(DEFAULT_SEARCH_LIMIT),
        };
        let ac_prefix = opt_str(req, "autocomplete_prefix")?;
        let resp = self.search.query(&query, caller).map_err(search_rpc_err)?;
        let autocomplete = ac_prefix
            .map(|pfx| self.search.autocomplete(pfx, caller, 10))
            .unwrap_or_default();

        let clar = match resp.clarification_needed {
            None => Value::Null,
            Some(c) => Value::Map(vec![
                kv("reason", sv(c.reason.as_str())),
                kv("prompt", sv(&c.prompt)),
                kv("candidate_projects", encode_str_list(&c.candidate_projects)),
            ]),
        };

        let metrics = self.search.metrics();
        let mut metrics_fields = vec![
            kv("keyword_hits", Value::U64(metrics.keyword_hits)),
            kv("semantic_hits", Value::U64(metrics.semantic_hits)),
            kv("avg_work_units", Value::U64(metrics.avg_work_units)),
            kv(
                "paused_for_power_or_input",
                Value::Bool(metrics.paused_for_power_or_input),
            ),
            kv(
                "visible_doc_count",
                Value::U64(self.search.visible_doc_count(caller) as u64),
            ),
        ];
        if caller.is_admin {
            metrics_fields.push(kv("index_bytes", Value::U64(metrics.index_bytes as u64)));
            metrics_fields.push(kv("doc_count", Value::U64(metrics.doc_count as u64)));
        }

        Ok(Value::Map(vec![
            kv("schema_version", sv(SEARCH_INDEX_SCHEMA_VERSION)),
            kv(
                "visible_match_count",
                Value::U64(resp.visible_match_count as u64),
            ),
            kv(
                "semantic_ranking_used",
                Value::Bool(resp.semantic_ranking_used),
            ),
            kv("work_units", Value::U64(resp.work_units)),
            kv(
                "hits",
                Value::List(resp.hits.iter().map(encode_search_hit).collect()),
            ),
            kv("clarification_needed", clar),
            kv("autocomplete", encode_str_list(&autocomplete)),
            kv("metrics", Value::Map(metrics_fields)),
        ]))
    }

    fn exec_search_forget(&mut self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        let doc_id = req_str(req, "doc_id")?;
        if !caller.is_admin && self.search.derived_summary(doc_id, caller).is_none() {
            return err_rpc(
                RBusError::Denied,
                "search_forget_denied",
                "Caller is not authorized to forget this document.",
            );
        }
        let removed = self.search.forget_item(doc_id).map_err(search_rpc_err)?;
        Ok(Value::Map(vec![
            kv("doc_id", sv(doc_id)),
            kv("removed", Value::Bool(removed)),
            kv(
                "visible_doc_count",
                Value::U64(self.search.visible_doc_count(caller) as u64),
            ),
        ]))
    }

    fn exec_search_revoke_source(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> RpcResult {
        let scope = req_str(req, "scope")?;
        if !caller.is_admin && !caller_can_revoke_scope(caller, scope) {
            return err_rpc(
                RBusError::Denied,
                "search_revoke_denied",
                "Caller cannot revoke a scope outside its own authority.",
            );
        }
        let report = self.search.revoke_source(scope).map_err(search_rpc_err)?;
        Ok(Value::Map(vec![
            kv("scope", sv(scope)),
            kv("removed_docs", Value::U64(report.removed_docs as u64)),
            kv(
                "scrubbed_summaries",
                Value::U64(report.scrubbed_summaries as u64),
            ),
            kv(
                "scrubbed_suggestions",
                Value::U64(report.scrubbed_suggestions as u64),
            ),
            kv(
                "scrubbed_autocomplete_entries",
                Value::U64(report.scrubbed_autocomplete_entries as u64),
            ),
        ]))
    }

    fn exec_search_rebuild(&mut self, caller: &CallerAuthView) -> RpcResult {
        self.search.rebuild_index();
        Ok(Value::Map(vec![
            kv("schema_version", sv(SEARCH_INDEX_SCHEMA_VERSION)),
            kv("rebuilt", Value::Bool(true)),
            kv(
                "visible_doc_count",
                Value::U64(self.search.visible_doc_count(caller) as u64),
            ),
            kv(
                "paused_for_power_or_input",
                Value::Bool(self.search.metrics().paused_for_power_or_input),
            ),
        ]))
    }

    fn exec_search_pause(&mut self, req: &CallRequest) -> RpcResult {
        let paused = req_bool(req, "paused")?;
        let reason = match opt_str(req, "reason")? {
            Some(r) => Some(PauseReason::parse(r).ok_or((
                RBusError::Invalid,
                "search_invalid_pause_reason",
                "Unknown pause reason.",
            ))?),
            None => None,
        };
        self.search.set_paused(paused, reason);
        let active_reason = self
            .search
            .pause_reason()
            .map(|r| sv(r.as_str()))
            .unwrap_or(Value::Null);
        Ok(Value::Map(vec![
            kv("indexing_paused", Value::Bool(self.search.is_paused())),
            kv("pause_reason", active_reason),
            kv(
                "paused_for_power_or_input",
                Value::Bool(self.search.metrics().paused_for_power_or_input),
            ),
        ]))
    }

    fn exec_vault_install_collection(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> RpcResult {
        let collection_id = req_str(req, "collection_id")?;
        let title = req_str(req, "title")?;
        let origin = req_str(req, "origin")?;
        let license = req_str(req, "license")?;
        let author = req_str(req, "author")?;
        let language = req_str(req, "language")?;
        let edition = req_str(req, "edition")?;
        let retrieval_date = req_str(req, "retrieval_date")?;
        let integrity_sha256_hex = req_str(req, "integrity_sha256_hex")?;
        let storage_bytes = opt_u64(req, "storage_bytes")?.unwrap_or(0) as usize;
        let section_anchors = opt_string_list(req, "section_anchors")?;
        let mut authorized_spaces = opt_string_list(req, "authorized_spaces")?;
        if authorized_spaces.is_empty() {
            authorized_spaces.push(caller.space_id.clone());
        } else if !caller.is_admin && authorized_spaces.iter().any(|s| s != &caller.space_id) {
            return err_rpc(
                RBusError::Denied,
                "vault_space_escalation_denied",
                "Non-admin caller cannot authorize collections for another space.",
            );
        }
        let pinned = opt_bool(req, "pinned")?.unwrap_or(false);
        let passages = parse_vault_passages(req, collection_id, edition)?;

        let manifest = CollectionManifest {
            collection_id: String::from(collection_id),
            title: String::from(title),
            origin: String::from(origin),
            license: String::from(license),
            author: String::from(author),
            language: String::from(language),
            edition: String::from(edition),
            retrieval_date: String::from(retrieval_date),
            integrity_sha256_hex: String::from(integrity_sha256_hex),
            storage_bytes,
            section_anchors,
            authorized_spaces,
            pinned,
        };
        let accounted_bytes = self
            .vault
            .install_collection(manifest, passages)
            .map_err(vault_rpc_err)?;

        Ok(Value::Map(vec![
            kv("schema_version", sv(KNOWLEDGE_VAULT_SCHEMA_VERSION)),
            kv("collection_id", sv(collection_id)),
            kv("edition", sv(edition)),
            kv("license", sv(license)),
            kv("accounted_bytes", Value::U64(accounted_bytes as u64)),
            kv(
                "visible_collection_count",
                Value::U64(self.vault.visible_collection_count(caller) as u64),
            ),
            kv("data_only", Value::Bool(true)),
        ]))
    }

    fn exec_vault_query(&mut self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        let text = req_str(req, "text")?;
        let query = VaultQuery {
            text: String::from(text),
            collection_id: opt_str(req, "collection_id")?.map(String::from),
            edition: opt_str(req, "edition")?.map(String::from),
            language: opt_str(req, "language")?.map(String::from),
            enable_local_semantic_ranking: opt_bool(req, "enable_local_semantic_ranking")?
                .unwrap_or(false),
            limit: opt_u64(req, "limit")?.map(|n| n as usize).unwrap_or(20),
        };
        let resp = self.vault.query(&query, caller).map_err(vault_rpc_err)?;
        Ok(Value::Map(vec![
            kv("schema_version", sv(KNOWLEDGE_VAULT_SCHEMA_VERSION)),
            kv(
                "visible_match_count",
                Value::U64(resp.visible_match_count as u64),
            ),
            kv(
                "conflicting_collections",
                encode_str_list(&resp.conflicting_collections),
            ),
            kv("work_units", Value::U64(resp.work_units)),
            kv("from_cache", Value::Bool(resp.from_cache)),
            kv("network_calls", Value::U64(resp.network_calls)),
            kv("model_calls", Value::U64(resp.model_calls)),
            kv(
                "hits",
                Value::List(resp.hits.iter().map(encode_vault_hit).collect()),
            ),
        ]))
    }

    fn exec_vault_compare_editions(&self, req: &CallRequest, caller: &CallerAuthView) -> RpcResult {
        let cid = req_str(req, "collection_id")?;
        let ed_a = req_str(req, "edition_a")?;
        let ed_b = req_str(req, "edition_b")?;
        let cmp = self
            .vault
            .compare_editions(cid, ed_a, ed_b, caller)
            .map_err(vault_rpc_err)?;
        Ok(encode_edition_comparison(&cmp))
    }

    fn exec_vault_remove_edition(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> RpcResult {
        let cid = req_str(req, "collection_id")?;
        let ed = req_str(req, "edition")?;
        if !caller.is_admin
            && !self
                .vault
                .list_visible_manifests(caller)
                .iter()
                .any(|m| m.collection_id == cid && m.edition == ed)
        {
            return err_rpc(
                RBusError::NotFound,
                "vault_edition_not_found",
                "Requested collection or edition was not found.",
            );
        }
        let freed = self.vault.remove_edition(cid, ed).map_err(vault_rpc_err)?;
        Ok(Value::Map(vec![
            kv("collection_id", sv(cid)),
            kv("edition", sv(ed)),
            kv("freed_bytes", Value::U64(freed as u64)),
            kv("status", sv("stale_removed")),
        ]))
    }

    fn exec_vault_revoke_collection(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> RpcResult {
        let cid = req_str(req, "collection_id")?;
        if !caller.is_admin
            && !self
                .vault
                .list_visible_manifests(caller)
                .iter()
                .any(|m| m.collection_id == cid)
        {
            return err_rpc(
                RBusError::NotFound,
                "vault_collection_not_found",
                "Requested collection was not found.",
            );
        }
        let report = self.vault.revoke_collection(cid).map_err(vault_rpc_err)?;
        Ok(Value::Map(vec![
            kv("collection_id", sv(cid)),
            kv(
                "removed_editions",
                Value::U64(report.removed_editions as u64),
            ),
            kv(
                "removed_passages",
                Value::U64(report.removed_passages as u64),
            ),
            kv(
                "scrubbed_cached_answers",
                Value::U64(report.scrubbed_cached_answers as u64),
            ),
            kv("freed_bytes", Value::U64(report.freed_bytes as u64)),
        ]))
    }
}
