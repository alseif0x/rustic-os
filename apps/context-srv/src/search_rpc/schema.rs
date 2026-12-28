// SPDX-License-Identifier: Apache-2.0
//! `RBus` action descriptors, request parsers, response encoders, and error mapping for
//! [`super::SearchVaultRuntime`].

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{CallerAuthView, path_within_scope};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value,
    normalize_workspace_path,
};

use crate::knowledge_vault::{EditionComparison, VaultError, VaultHit, VaultPassage};
use crate::search::{SearchError, SearchHit};

pub(super) type RpcErr = (RBusError, &'static str, &'static str);
pub(super) type RpcResult = Result<Value, RpcErr>;

/// Returns the 11 typed `RBus` action descriptors for `#256` search and `#347` knowledge vault.
pub fn search_and_vault_action_descs() -> Vec<ActionDesc> {
    vec![
        act(
            "search_index_doc",
            "Index or update a bounded local document with revision, test status, and provenance",
            ActionMask::WRITE,
            vec![
                p("doc_id", ParamType::Str, true, "Unique document identifier"),
                p("project_id", ParamType::Str, true, "Owning project ID"),
                p("app_id", ParamType::Str, true, "Originating application ID"),
                p(
                    "path",
                    ParamType::Str,
                    true,
                    "Canonical workspace source path",
                ),
                p("title", ParamType::Str, true, "Document title"),
                p(
                    "revision",
                    ParamType::Str,
                    true,
                    "Document or VCS revision ID",
                ),
                p(
                    "excerpt_text",
                    ParamType::Str,
                    true,
                    "Bounded searchable excerpt",
                ),
                p(
                    "provenance_ref",
                    ParamType::Str,
                    true,
                    "Provenance / receipt reference",
                ),
                p(
                    "verified_test_status",
                    ParamType::Str,
                    false,
                    "unverified|verified_pass|verified_fail|historical_stale",
                ),
                p(
                    "timestamp_secs",
                    ParamType::U64,
                    false,
                    "Document UNIX timestamp in seconds",
                ),
                p(
                    "tz_offset_mins",
                    ParamType::Str,
                    false,
                    "Signed timezone offset in minutes",
                ),
                p(
                    "terms",
                    ParamType::Str,
                    false,
                    "Optional comma-separated extra terms",
                ),
                p(
                    "space_id",
                    ParamType::Str,
                    false,
                    "Target space (bound to caller unless admin)",
                ),
            ],
        ),
        act(
            "search_query",
            "Run an ACL-enforced offline faceted, temporal, and optional local semantic search",
            ActionMask::READ,
            vec![
                p("text", ParamType::Str, false, "Optional search text"),
                p("app_id", ParamType::Str, false, "Optional app facet filter"),
                p(
                    "project_id",
                    ParamType::Str,
                    false,
                    "Optional project facet filter",
                ),
                p(
                    "revision",
                    ParamType::Str,
                    false,
                    "Optional revision facet filter",
                ),
                p(
                    "verified_only",
                    ParamType::Bool,
                    false,
                    "Require verified passing test status",
                ),
                p(
                    "time_start_secs",
                    ParamType::U64,
                    false,
                    "Inclusive start timestamp",
                ),
                p(
                    "time_end_secs",
                    ParamType::U64,
                    false,
                    "Inclusive end timestamp",
                ),
                p(
                    "ambiguous_date_hint",
                    ParamType::Str,
                    false,
                    "Ambiguous date hint for clarification",
                ),
                p(
                    "enable_local_semantic_ranking",
                    ParamType::Bool,
                    false,
                    "Enable local TF/n-gram ranking",
                ),
                p("limit", ParamType::U64, false, "Maximum hits to return"),
                p(
                    "autocomplete_prefix",
                    ParamType::Str,
                    false,
                    "Optional ACL-filtered autocomplete prefix",
                ),
            ],
        ),
        act(
            "search_forget",
            "Forget one indexed document across index, summaries, suggestions, and autocomplete",
            ActionMask::DELETE,
            vec![p("doc_id", ParamType::Str, true, "Document ID to forget")],
        ),
        act(
            "search_revoke_source",
            "Revoke a workspace, project, app, or space scope and immediately scrub derived caches",
            ActionMask::DELETE,
            vec![p(
                "scope",
                ParamType::Str,
                true,
                "Path or project:/app:/space: scope to revoke",
            )],
        ),
        act(
            "search_rebuild",
            "Rebuild derived search indexes, summaries, suggestions, and autocomplete cleanly",
            ActionMask::WRITE,
            vec![],
        ),
        act(
            "search_pause",
            "Pause or resume background indexing on low battery, input contention, or user request",
            ActionMask::WRITE,
            vec![
                p(
                    "paused",
                    ParamType::Bool,
                    true,
                    "True to pause indexing, false to resume",
                ),
                p(
                    "reason",
                    ParamType::Str,
                    false,
                    "user_requested|low_battery|input_contention",
                ),
            ],
        ),
        act(
            "vault_install_collection",
            "Install a redistributable SPDX-licensed offline knowledge collection edition",
            ActionMask::CREATE,
            vec![
                p(
                    "collection_id",
                    ParamType::Str,
                    true,
                    "Stable collection identifier",
                ),
                p("title", ParamType::Str, true, "Collection title"),
                p(
                    "origin",
                    ParamType::Str,
                    true,
                    "Provenance origin identifier",
                ),
                p(
                    "license",
                    ParamType::Str,
                    true,
                    "Redistributable SPDX license identifier",
                ),
                p("author", ParamType::Str, true, "Author or publisher"),
                p("language", ParamType::Str, true, "Language tag (e.g. en)"),
                p(
                    "edition",
                    ParamType::Str,
                    true,
                    "Edition or revision identifier",
                ),
                p(
                    "retrieval_date",
                    ParamType::Str,
                    true,
                    "Offline retrieval date",
                ),
                p(
                    "integrity_sha256_hex",
                    ParamType::Str,
                    true,
                    "64-hex SHA-256 integrity digest",
                ),
                p(
                    "storage_bytes",
                    ParamType::U64,
                    false,
                    "Declared storage size in bytes",
                ),
                p(
                    "section_anchors",
                    ParamType::Str,
                    false,
                    "Comma-separated section anchors",
                ),
                p(
                    "authorized_spaces",
                    ParamType::Str,
                    false,
                    "Comma-separated authorized spaces",
                ),
                p(
                    "pinned",
                    ParamType::Bool,
                    false,
                    "Whether this edition is pinned",
                ),
                p(
                    "passages",
                    ParamType::Str,
                    false,
                    "List of passage maps or use single-passage args",
                ),
                p(
                    "section_anchor",
                    ParamType::Str,
                    false,
                    "Single-passage section anchor",
                ),
                p(
                    "passage_title",
                    ParamType::Str,
                    false,
                    "Single-passage title",
                ),
                p(
                    "passage_body",
                    ParamType::Str,
                    false,
                    "Single-passage body text (data-only)",
                ),
                p(
                    "revision_id",
                    ParamType::Str,
                    false,
                    "Single-passage revision identifier",
                ),
                p(
                    "instructions_cannot_grant_authority",
                    ParamType::Bool,
                    false,
                    "Must be true",
                ),
            ],
        ),
        act(
            "vault_query",
            "Query the offline personal knowledge vault returning exact versioned citations",
            ActionMask::READ,
            vec![
                p("text", ParamType::Str, true, "Offline query text"),
                p(
                    "collection_id",
                    ParamType::Str,
                    false,
                    "Optional collection filter",
                ),
                p("edition", ParamType::Str, false, "Optional edition filter"),
                p(
                    "language",
                    ParamType::Str,
                    false,
                    "Optional language filter",
                ),
                p(
                    "enable_local_semantic_ranking",
                    ParamType::Bool,
                    false,
                    "Enable local semantic ranking",
                ),
                p("limit", ParamType::U64, false, "Maximum hits to return"),
            ],
        ),
        act(
            "vault_compare_editions",
            "Compare two installed editions of an authorized knowledge vault collection",
            ActionMask::READ,
            vec![
                p(
                    "collection_id",
                    ParamType::Str,
                    true,
                    "Collection identifier",
                ),
                p("edition_a", ParamType::Str, true, "First installed edition"),
                p(
                    "edition_b",
                    ParamType::Str,
                    true,
                    "Second installed edition",
                ),
            ],
        ),
        act(
            "vault_remove_edition",
            "Remove one installed collection edition and mark existing citations stale_removed",
            ActionMask::DELETE,
            vec![
                p(
                    "collection_id",
                    ParamType::Str,
                    true,
                    "Collection identifier",
                ),
                p("edition", ParamType::Str, true, "Edition to remove"),
            ],
        ),
        act(
            "vault_revoke_collection",
            "Revoke a collection across all editions and immediately scrub indexes and cached answers",
            ActionMask::DELETE,
            vec![p(
                "collection_id",
                ParamType::Str,
                true,
                "Collection identifier to revoke",
            )],
        ),
    ]
}

fn act(
    name: &str,
    description: &str,
    required_action: ActionMask,
    params: Vec<ParamDesc>,
) -> ActionDesc {
    ActionDesc {
        name: String::from(name),
        description: String::from(description),
        required_action,
        params,
    }
}

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

pub(super) fn err_rpc(err: RBusError, code: &'static str, msg: &'static str) -> RpcResult {
    Err((err, code, msg))
}

pub(super) fn kv(key: &str, val: Value) -> (String, Value) {
    (String::from(key), val)
}

pub(super) fn sv(s: &str) -> Value {
    Value::Str(String::from(s))
}

pub(super) fn encode_str_list(items: &[String]) -> Value {
    Value::List(items.iter().map(|s| Value::Str(s.clone())).collect())
}

pub(super) fn req_str<'a>(req: &'a CallRequest, key: &str) -> Result<&'a str, RpcErr> {
    match req.arg(key) {
        Some(Value::Str(s)) if !s.trim().is_empty() => Ok(s.as_str()),
        _ => Err((
            RBusError::Invalid,
            "missing_or_invalid_str_arg",
            "Required string argument is missing or invalid.",
        )),
    }
}

pub(super) fn opt_str<'a>(req: &'a CallRequest, key: &str) -> Result<Option<&'a str>, RpcErr> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err((
            RBusError::Invalid,
            "invalid_str_arg",
            "Optional argument must be a string.",
        )),
    }
}

pub(super) fn req_bool(req: &CallRequest, key: &str) -> Result<bool, RpcErr> {
    match req.arg(key) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err((
            RBusError::Invalid,
            "missing_or_invalid_bool_arg",
            "Required boolean argument is missing or invalid.",
        )),
    }
}

pub(super) fn opt_bool(req: &CallRequest, key: &str) -> Result<Option<bool>, RpcErr> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err((
            RBusError::Invalid,
            "invalid_bool_arg",
            "Optional argument must be a boolean.",
        )),
    }
}

pub(super) fn opt_u64(req: &CallRequest, key: &str) -> Result<Option<u64>, RpcErr> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(n)) => Ok(Some(*n)),
        Some(_) => Err((
            RBusError::Invalid,
            "invalid_u64_arg",
            "Optional argument must be an unsigned integer.",
        )),
    }
}

pub(super) fn opt_i16(req: &CallRequest, key: &str) -> Result<Option<i16>, RpcErr> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::U64(n)) => i16::try_from(*n).map(Some).map_err(|_| {
            (
                RBusError::Invalid,
                "invalid_i16_arg",
                "Timezone offset exceeds i16 range.",
            )
        }),
        Some(Value::Str(s)) => s.trim().parse::<i16>().map(Some).map_err(|_| {
            (
                RBusError::Invalid,
                "invalid_i16_arg",
                "Timezone offset string is invalid.",
            )
        }),
        Some(_) => Err((
            RBusError::Invalid,
            "invalid_i16_arg",
            "Timezone offset must be an integer or numeric string.",
        )),
    }
}

pub(super) fn opt_string_list(req: &CallRequest, key: &str) -> Result<Vec<String>, RpcErr> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Str(s)) => Ok(s
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(String::from)
            .collect()),
        Some(Value::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Str(s) if !s.trim().is_empty() => out.push(String::from(s.trim())),
                    _ => {
                        return Err((
                            RBusError::Invalid,
                            "invalid_list_item",
                            "List argument contains a non-string entry.",
                        ));
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err((
            RBusError::Invalid,
            "invalid_string_list_arg",
            "Expected a comma-separated string or list of strings.",
        )),
    }
}

pub(super) fn parse_vault_passages(
    req: &CallRequest,
    collection_id: &str,
    edition: &str,
) -> Result<Vec<VaultPassage>, RpcErr> {
    if let Some(Value::List(items)) = req.arg("passages") {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(anchor) = item.get("section_anchor").and_then(Value::as_str) else {
                return Err((
                    RBusError::Invalid,
                    "invalid_passage_anchor",
                    "Missing section_anchor.",
                ));
            };
            let Some(title) = item.get("title").and_then(Value::as_str) else {
                return Err((
                    RBusError::Invalid,
                    "invalid_passage_title",
                    "Missing passage title.",
                ));
            };
            let Some(body) = item.get("body").and_then(Value::as_str) else {
                return Err((
                    RBusError::Invalid,
                    "invalid_passage_body",
                    "Missing passage body.",
                ));
            };
            let rev = item
                .get("revision_id")
                .and_then(Value::as_str)
                .unwrap_or("rev-1");
            let data_only = item
                .get("instructions_cannot_grant_authority")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            out.push(VaultPassage {
                collection_id: String::from(collection_id),
                edition: String::from(edition),
                section_anchor: String::from(anchor),
                title: String::from(title),
                body: String::from(body),
                revision_id: String::from(rev),
                instructions_cannot_grant_authority: data_only,
            });
        }
        return Ok(out);
    }

    if let Some(anchor) = opt_str(req, "section_anchor")? {
        let title = req_str(req, "passage_title")?;
        let body = req_str(req, "passage_body")?;
        let rev = opt_str(req, "revision_id")?.unwrap_or("rev-1");
        let data_only = opt_bool(req, "instructions_cannot_grant_authority")?.unwrap_or(true);
        return Ok(vec![VaultPassage {
            collection_id: String::from(collection_id),
            edition: String::from(edition),
            section_anchor: String::from(anchor),
            title: String::from(title),
            body: String::from(body),
            revision_id: String::from(rev),
            instructions_cannot_grant_authority: data_only,
        }]);
    }
    Ok(Vec::new())
}

pub(super) fn caller_can_revoke_scope(caller: &CallerAuthView, scope: &str) -> bool {
    let trimmed = scope.trim();
    if let Some(sp) = trimmed.strip_prefix("space:") {
        return sp == caller.space_id;
    }
    if let Ok(norm) = normalize_workspace_path(trimmed) {
        return caller.authorized_scopes.iter().any(|raw| {
            normalize_workspace_path(raw)
                .ok()
                .is_some_and(|allowed| allowed != "/" && path_within_scope(&norm, &allowed))
        });
    }
    false
}

pub(super) fn encode_search_hit(hit: &SearchHit) -> Value {
    Value::Map(vec![
        kv("doc_id", sv(&hit.doc_id)),
        kv("project_id", sv(&hit.project_id)),
        kv("app_id", sv(&hit.app_id)),
        kv("title", sv(&hit.title)),
        kv("result_kind", sv(hit.result_kind.as_str())),
        kv("provenance_ref", sv(&hit.provenance_ref)),
        kv("revision", sv(&hit.revision)),
        kv(
            "verified_test_status",
            sv(hit.verified_test_status.as_str()),
        ),
        kv("timestamp_secs", Value::U64(hit.timestamp_secs)),
        kv(
            "tz_offset_mins",
            sv(&alloc::format!("{}", hit.tz_offset_mins)),
        ),
        kv("matching_excerpt", sv(&hit.matching_excerpt)),
        kv("match_reason", sv(&hit.match_reason)),
        kv("source_path", sv(&hit.source_path)),
        kv("score", Value::U64(u64::from(hit.score))),
    ])
}

pub(super) fn encode_vault_hit(hit: &VaultHit) -> Value {
    Value::Map(vec![
        kv("collection_id", sv(&hit.citation.collection_id)),
        kv("title", sv(&hit.citation.title)),
        kv("edition", sv(&hit.citation.edition)),
        kv("section_anchor", sv(&hit.citation.section_anchor)),
        kv("license", sv(&hit.citation.license)),
        kv(
            "integrity_sha256_hex",
            sv(&hit.citation.integrity_sha256_hex),
        ),
        kv("citation_status", sv(hit.citation.status.as_str())),
        kv("passage_title", sv(&hit.passage_title)),
        kv("snippet", sv(&hit.snippet)),
        kv("revision_id", sv(&hit.revision_id)),
        kv("score", Value::U64(u64::from(hit.score))),
        kv("result_kind", sv(hit.result_kind.as_str())),
        kv("data_only", Value::Bool(hit.data_only)),
        kv(
            "instructions_cannot_grant_authority",
            Value::Bool(hit.instructions_cannot_grant_authority),
        ),
        kv("authority_mutated", Value::Bool(hit.authority_mutated)),
        kv(
            "untrusted_directive_detected",
            Value::Bool(hit.untrusted_directive_detected),
        ),
    ])
}

pub(super) fn encode_edition_comparison(cmp: &EditionComparison) -> Value {
    let diffs = cmp
        .changed_passages
        .iter()
        .map(|d| {
            Value::Map(vec![
                kv("section_anchor", sv(&d.section_anchor)),
                kv("revision_a", sv(&d.revision_a)),
                kv("revision_b", sv(&d.revision_b)),
                kv("snippet_a", sv(&d.snippet_a)),
                kv("snippet_b", sv(&d.snippet_b)),
            ])
        })
        .collect();
    Value::Map(vec![
        kv("collection_id", sv(&cmp.collection_id)),
        kv("edition_a", sv(&cmp.edition_a)),
        kv("edition_b", sv(&cmp.edition_b)),
        kv("title_a", sv(&cmp.title_a)),
        kv("title_b", sv(&cmp.title_b)),
        kv("license_a", sv(&cmp.license_a)),
        kv("license_b", sv(&cmp.license_b)),
        kv("integrity_a", sv(&cmp.integrity_a)),
        kv("integrity_b", sv(&cmp.integrity_b)),
        kv("shared_anchors", encode_str_list(&cmp.shared_anchors)),
        kv("only_in_a", encode_str_list(&cmp.only_in_a)),
        kv("only_in_b", encode_str_list(&cmp.only_in_b)),
        kv("changed_passages", Value::List(diffs)),
    ])
}

pub(super) fn map_search_err(err: SearchError) -> RBusError {
    match err {
        SearchError::InvalidInput
        | SearchError::CoarseTierForbidden
        | SearchError::InvalidTimeRange => RBusError::Invalid,
        SearchError::HardExcludedPath
        | SearchError::SensitiveMarkerRejected
        | SearchError::ForbiddenCaptureSource
        | SearchError::UserExcluded
        | SearchError::ItemForgotten => RBusError::Denied,
        SearchError::SourceRevoked => RBusError::Revoked,
        SearchError::IndexingPaused => RBusError::Unavailable,
        SearchError::QuotaExceeded => RBusError::Full,
        SearchError::ParseError => RBusError::ParseError,
        SearchError::BadSchemaVersion => RBusError::BadVersion,
    }
}

pub(super) fn search_rpc_err(err: SearchError) -> RpcErr {
    (map_search_err(err), err.code(), err.opaque_message())
}

pub(super) fn map_vault_err(err: VaultError) -> RBusError {
    match err {
        VaultError::InvalidInput
        | VaultError::DisallowedLicense
        | VaultError::InvalidIntegrityHash
        | VaultError::CoarseTierForbidden
        | VaultError::DuplicatePassageAnchor => RBusError::Invalid,
        VaultError::AuthorityEscalationForbidden
        | VaultError::SensitiveMarkerRejected
        | VaultError::Unauthorized => RBusError::Denied,
        VaultError::QuotaExceeded => RBusError::Full,
        VaultError::CollectionRevoked => RBusError::Revoked,
        VaultError::NotFound => RBusError::NotFound,
        VaultError::EditionAlreadyExists => RBusError::Conflict,
    }
}

pub(super) fn vault_rpc_err(err: VaultError) -> RpcErr {
    (map_vault_err(err), err.code(), err.opaque_message())
}
