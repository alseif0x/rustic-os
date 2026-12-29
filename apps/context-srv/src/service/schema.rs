// SPDX-License-Identifier: Apache-2.0
//! Typed `M112` `RBus` schema descriptor (`ServiceDesc`) for `service:context-engine`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionDesc, ActionMask, ParamDesc, ParamType, ServiceDesc};

/// Dynamic `M112` RBus service name registered by `context-srv`.
pub const CONTEXT_ENGINE_SERVICE_NAME: &str = "context-engine";
/// Semantic version advertised in `ServiceDesc`.
pub const CONTEXT_ENGINE_SERVICE_VERSION: &str = "1.0.0";

/// Builds the typed `M112` `ServiceDesc` for `service:context-engine`.
pub fn context_engine_service_desc() -> ServiceDesc {
    let mut actions = vec![
        act(
            "journal_prepare",
            "Prepare a 2PC revision-aware causal journal operation",
            ActionMask::WRITE,
            vec![
                param(
                    "workspace_id",
                    ParamType::Str,
                    true,
                    "Workspace or space ID",
                ),
                param("service", ParamType::Str, true, "Originating service name"),
                param("actor", ParamType::Str, true, "Acting principal label"),
                param("object_id", ParamType::Str, true, "Unique object identity"),
                param("path", ParamType::Str, true, "Canonical target path"),
                param("action_kind", ParamType::Str, true, "Journal action kind"),
                param(
                    "effect_class",
                    ParamType::Str,
                    false,
                    "ADR-0008 effect class",
                ),
                param(
                    "attestation",
                    ParamType::Str,
                    false,
                    "Boundary attestation kind",
                ),
                param("idempotency_key", ParamType::Str, false, "Retry dedup key"),
            ],
        ),
        act(
            "journal_commit",
            "Commit a prepared causal journal operation with output revision",
            ActionMask::WRITE,
            vec![
                param("op_id", ParamType::U64, true, "Prepared operation ID"),
                param("object_id", ParamType::Str, false, "Output object ID"),
                param("path", ParamType::Str, false, "Output canonical path"),
                param("revision", ParamType::U64, false, "Output revision number"),
                param("content_sha256", ParamType::Str, false, "Output digest"),
                param("receipt_id", ParamType::Str, false, "ProofReceipt ID"),
                param("verifier_ref", ParamType::Str, false, "Verifier reference"),
            ],
        ),
        act(
            "journal_abort",
            "Abort a prepared causal journal operation",
            ActionMask::WRITE,
            vec![
                param("op_id", ParamType::U64, true, "Prepared operation ID"),
                param("reason", ParamType::Str, false, "Abort reason"),
            ],
        ),
        act(
            "journal_query",
            "Query causal journal operations filtered by CallerAuthView",
            ActionMask::READ,
            vec![
                param("workspace_id", ParamType::Str, false, "Workspace filter"),
                param("path_prefix", ParamType::Str, false, "Path prefix filter"),
                param("commit_phase", ParamType::Str, false, "2PC phase filter"),
                param("intent_id", ParamType::U64, false, "Intent ID filter"),
                param("mission_id", ParamType::U64, false, "Mission ID filter"),
                param("limit", ParamType::U64, false, "Maximum records"),
            ],
        ),
        act(
            "context_append",
            "Append project, activity, decision, evidence, question, action, or correction",
            ActionMask::WRITE,
            vec![
                param("record_type", ParamType::Str, true, "Record variant name"),
                param("project_id", ParamType::Str, true, "Project identifier"),
                param("space_id", ParamType::Str, false, "Workspace/space ID"),
                param("scope_path", ParamType::Str, false, "Canonical scope path"),
            ],
        ),
        act(
            "context_query",
            "Query visible project context records under CallerAuthView",
            ActionMask::READ,
            vec![
                param("project_id", ParamType::Str, true, "Project identifier"),
                param(
                    "include_stale",
                    ParamType::Bool,
                    false,
                    "Include stale items",
                ),
            ],
        ),
        act(
            "context_invalidate",
            "Record a relevant revision edit and mark affected evidence stale",
            ActionMask::WRITE,
            vec![
                param("project_id", ParamType::Str, true, "Project identifier"),
                param("scope_path", ParamType::Str, true, "Scope path of edit"),
                param(
                    "affected_paths",
                    ParamType::Str,
                    true,
                    "Comma-separated affected paths",
                ),
                param("from_revision", ParamType::Str, true, "Prior revision"),
                param("to_revision", ParamType::Str, true, "New revision"),
                param("actor", ParamType::Str, true, "Editing actor"),
                param("summary", ParamType::Str, true, "Edit summary"),
            ],
        ),
        act(
            "context_handoff",
            "Build a credential-free compact plain-language project handoff",
            ActionMask::READ,
            vec![param(
                "project_id",
                ParamType::Str,
                true,
                "Project identifier",
            )],
        ),
        act(
            "context_forget",
            "Forget context records or revoke a source scope immediately",
            ActionMask::DELETE,
            vec![
                param("project_id", ParamType::Str, false, "Project identifier"),
                param("scope_path", ParamType::Str, false, "Scope to forget"),
                param("evidence_id", ParamType::U64, false, "Evidence ID"),
                param("decision_id", ParamType::U64, false, "Decision ID"),
                param("revoke_source", ParamType::Str, false, "Scope to revoke"),
            ],
        ),
        act(
            "graph_link",
            "Add a relation node, add a directed link, or correct an existing link",
            ActionMask::WRITE,
            vec![
                param("mode", ParamType::Str, false, "node | link | correct"),
                param("space_id", ParamType::Str, false, "Workspace/space ID"),
                param("scope_path", ParamType::Str, false, "Canonical scope path"),
            ],
        ),
        act(
            "graph_query",
            "Run bounded ACL-enforced BFS/DFS traversal over the semantic graph",
            ActionMask::READ,
            vec![
                param("start_node_id", ParamType::Str, true, "Start node ID"),
                param("mode", ParamType::Str, false, "bfs | dfs"),
                param("max_depth", ParamType::U64, false, "Traversal max depth"),
                param("max_visited", ParamType::U64, false, "Max visited nodes"),
                param("max_results", ParamType::U64, false, "Max result nodes"),
                param(
                    "include_stale",
                    ParamType::Bool,
                    false,
                    "Include stale items",
                ),
            ],
        ),
        act(
            "graph_archive_preview",
            "Preview read-only project archive impact and shared service warnings",
            ActionMask::READ,
            vec![param(
                "project_id",
                ParamType::Str,
                true,
                "Project node identifier",
            )],
        ),
        act(
            "graph_forget",
            "Forget a link/node or invalidate/revoke a source scope in the graph",
            ActionMask::DELETE,
            vec![
                param("edge_id", ParamType::U64, false, "Edge ID to forget"),
                param("node_id", ParamType::Str, false, "Node ID to forget"),
                param(
                    "invalidate_source",
                    ParamType::Str,
                    false,
                    "Source scope to invalidate and rebuild",
                ),
                param("revoke_source", ParamType::Str, false, "Scope to revoke"),
            ],
        ),
    ];
    actions.extend(crate::search_rpc::search_and_vault_action_descs());
    actions.extend(crate::continuum_rpc::continuum_action_descs());

    ServiceDesc {
        name: String::from(CONTEXT_ENGINE_SERVICE_NAME),
        version: String::from(CONTEXT_ENGINE_SERVICE_VERSION),
        description: String::from(
            "Standalone Ring-3 Continuum Context Engine, 2PC Causal Journal, and Semantic Graph",
        ),
        actions,
    }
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

fn param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}
