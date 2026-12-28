// SPDX-License-Identifier: Apache-2.0
//! `context_*` and `graph_*` RBus action handlers for [`ContextServer`].

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::CallerAuthView;
use rustic_rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::context_engine::{
    CONTEXT_ENGINE_SCHEMA_VERSION, ContextEngineError, EvidenceKind, NewActivityRequest,
    NewDecisionRequest, NewEvidenceRequest, NewNextActionRequest, NewOpenQuestionRequest,
    NewProjectRequest, UserCorrectionRequest,
};
use crate::graph::{
    CorrectEdgeRequest, EdgeKind, GraphError, NewEdgeRequest, NewNodeRequest, NodeKind,
    TraversalBounds, TraversalMode, TraversalQuery,
};

use super::{
    ContextServer, err_resp, kv, ok_resp, opt_bool, opt_str, opt_u64, req_str, split_csv_arg,
    str_list, sv,
};

impl ContextServer {
    pub(super) fn handle_context_append(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let Ok(record_type) = req_str(req, "record_type") else {
            return err_resp(RBusError::Invalid, "missing_record_type");
        };
        let Ok(project_id) = req_str(req, "project_id") else {
            return err_resp(RBusError::Invalid, "missing_project_id");
        };
        let space_id = opt_str(req, "space_id").unwrap_or(&caller.space_id);

        match record_type {
            "project" => {
                let (Ok(scope), Ok(title), Ok(goal), Ok(rev)) = (
                    req_str(req, "scope_path"),
                    req_str(req, "title"),
                    req_str(req, "original_goal"),
                    req_str(req, "revision"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_project_fields");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.context.create_project(NewProjectRequest {
                    project_id: String::from(project_id),
                    space_id: String::from(space_id),
                    scope_path: String::from(scope),
                    title: String::from(title),
                    original_goal: String::from(goal),
                    current_revision: String::from(rev),
                    tick,
                }) {
                    Ok(()) => ok_resp(Value::Map(vec![
                        kv("project_id", sv(project_id)),
                        kv("record_type", sv("project")),
                    ])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "activity" => {
                let (Ok(scope), Ok(actor), Ok(summary)) = (
                    req_str(req, "scope_path"),
                    req_str(req, "actor"),
                    req_str(req, "summary"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_activity_fields");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.context.record_activity(NewActivityRequest {
                    project_id: String::from(project_id),
                    scope_path: String::from(scope),
                    actor: String::from(actor),
                    summary: String::from(summary),
                    affected_paths: split_csv_arg(req, "affected_paths"),
                    from_revision: opt_str(req, "from_revision").map(String::from),
                    to_revision: opt_str(req, "to_revision").map(String::from),
                    attempt_outcome: opt_str(req, "attempt_outcome").map(String::from),
                    tick,
                }) {
                    Ok(id) => ok_resp(Value::Map(vec![kv("activity_id", Value::U64(id))])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "decision" => {
                let (Ok(scope), Ok(actor), Ok(summary), Ok(rationale), Ok(rev)) = (
                    req_str(req, "scope_path"),
                    req_str(req, "actor"),
                    req_str(req, "summary"),
                    req_str(req, "rationale"),
                    req_str(req, "revision"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_decision_fields");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.context.record_decision(NewDecisionRequest {
                    project_id: String::from(project_id),
                    scope_path: String::from(scope),
                    actor: String::from(actor),
                    summary: String::from(summary),
                    rationale: String::from(rationale),
                    plan_changing: opt_bool(req, "plan_changing").unwrap_or(false),
                    revision: String::from(rev),
                    tick,
                }) {
                    Ok(id) => ok_resp(Value::Map(vec![kv("decision_id", Value::U64(id))])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "evidence" => {
                let (Ok(kind_raw), Ok(actor), Ok(claim), Ok(source_ref), Ok(rev), Ok(env)) = (
                    req_str(req, "kind"),
                    req_str(req, "actor"),
                    req_str(req, "claim"),
                    req_str(req, "source_ref"),
                    req_str(req, "revision"),
                    req_str(req, "environment"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_evidence_fields");
                };
                let Some(kind) = EvidenceKind::parse(kind_raw) else {
                    return err_resp(RBusError::Invalid, "invalid_evidence_kind");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, source_ref) {
                    return resp;
                }
                match self.context.record_evidence(NewEvidenceRequest {
                    project_id: String::from(project_id),
                    kind,
                    actor: String::from(actor),
                    claim: String::from(claim),
                    source_ref: String::from(source_ref),
                    revision: String::from(rev),
                    tick,
                    environment: String::from(env),
                    verifier_procedure: opt_str(req, "verifier_procedure").map(String::from),
                    verifier_actor: opt_str(req, "verifier_actor").map(String::from),
                    passed: opt_bool(req, "passed"),
                }) {
                    Ok(id) => ok_resp(Value::Map(vec![kv("evidence_id", Value::U64(id))])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "promote_evidence" => {
                let (Some(eid), Ok(v_actor), Ok(v_proc), Ok(env), Some(passed)) = (
                    opt_u64(req, "evidence_id"),
                    req_str(req, "verifier_actor"),
                    req_str(req, "verifier_procedure"),
                    req_str(req, "environment"),
                    opt_bool(req, "passed"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_promote_fields");
                };
                let Some((ev_space, ev_src)) = self
                    .context
                    .get_evidence(eid)
                    .map(|e| (e.space_id.clone(), e.source_ref.clone()))
                else {
                    return err_resp(
                        RBusError::NotFound,
                        ContextEngineError::RecordNotFound.code(),
                    );
                };
                if let Err(resp) = self.enforce_write_scope(caller, &ev_space, &ev_src) {
                    return resp;
                }
                match self
                    .context
                    .promote_evidence_to_verified(eid, v_actor, v_proc, env, passed, tick)
                {
                    Ok(item) => ok_resp(Value::Map(vec![
                        kv("evidence_id", Value::U64(item.evidence_id)),
                        kv("kind", sv(item.kind.as_str())),
                        kv("disputed", Value::Bool(item.disputed)),
                    ])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "question" => {
                let (Ok(scope), Ok(question)) =
                    (req_str(req, "scope_path"), req_str(req, "question"))
                else {
                    return err_resp(RBusError::Invalid, "missing_question_fields");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.context.record_open_question(NewOpenQuestionRequest {
                    project_id: String::from(project_id),
                    scope_path: String::from(scope),
                    question: String::from(question),
                    blocker: opt_bool(req, "blocker").unwrap_or(false),
                    tick,
                }) {
                    Ok(id) => ok_resp(Value::Map(vec![kv("question_id", Value::U64(id))])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "next_action" => {
                let (Ok(scope), Ok(desc)) =
                    (req_str(req, "scope_path"), req_str(req, "description"))
                else {
                    return err_resp(RBusError::Invalid, "missing_next_action_fields");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.context.record_next_action(NewNextActionRequest {
                    project_id: String::from(project_id),
                    scope_path: String::from(scope),
                    description: String::from(desc),
                    verification_step: opt_str(req, "verification_step").map(String::from),
                    tick,
                }) {
                    Ok(id) => ok_resp(Value::Map(vec![kv("action_id", Value::U64(id))])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            "correction" => {
                let (Ok(scope), Ok(actor), Ok(summary), Ok(rationale), Ok(rev)) = (
                    req_str(req, "scope_path"),
                    req_str(req, "actor"),
                    req_str(req, "summary"),
                    req_str(req, "rationale"),
                    req_str(req, "revision"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_correction_fields");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.context.apply_user_correction(UserCorrectionRequest {
                    project_id: String::from(project_id),
                    scope_path: String::from(scope),
                    user_actor: String::from(actor),
                    target_decision_id: opt_u64(req, "target_decision_id"),
                    updated_goal: opt_str(req, "updated_goal").map(String::from),
                    correction_summary: String::from(summary),
                    rationale: String::from(rationale),
                    revision: String::from(rev),
                    tick,
                }) {
                    Ok(id) => ok_resp(Value::Map(vec![kv("decision_id", Value::U64(id))])),
                    Err(err) => err_resp(map_context_err(err), err.code()),
                }
            }
            _ => err_resp(RBusError::Invalid, "unknown_record_type"),
        }
    }

    pub(super) fn handle_context_query(
        &self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> CallResponse {
        let Ok(project_id) = req_str(req, "project_id") else {
            return err_resp(RBusError::Invalid, "missing_project_id");
        };
        let include_stale = opt_bool(req, "include_stale").unwrap_or(true);
        match self
            .context
            .query_project(project_id, caller, include_stale)
        {
            Ok(view) => {
                let ev_list: Vec<Value> = view
                    .evidence
                    .iter()
                    .map(|e| {
                        Value::Map(vec![
                            kv("evidence_id", Value::U64(e.evidence_id)),
                            kv("kind", sv(e.kind.as_str())),
                            kv("actor", sv(&e.actor)),
                            kv("source_ref", sv(&e.source_ref)),
                            kv("revision", sv(&e.revision)),
                            kv("environment", sv(&e.environment)),
                            kv("historical_stale", Value::Bool(e.historical_stale)),
                            kv("rerun_requested", Value::Bool(e.rerun_requested)),
                            kv("disputed", Value::Bool(e.disputed)),
                        ])
                    })
                    .collect();
                ok_resp(Value::Map(vec![
                    kv("schema_version", sv(CONTEXT_ENGINE_SCHEMA_VERSION)),
                    kv("project_id", sv(&view.project.project_id)),
                    kv("current_revision", sv(&view.project.current_revision)),
                    kv("decision_count", Value::U64(view.decisions.len() as u64)),
                    kv("evidence_count", Value::U64(ev_list.len() as u64)),
                    kv("evidence", Value::List(ev_list)),
                ]))
            }
            Err(err) => err_resp(map_context_err(err), err.code()),
        }
    }

    pub(super) fn handle_context_invalidate(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let (Ok(project_id), Ok(scope), Ok(from_rev), Ok(to_rev), Ok(actor), Ok(summary)) = (
            req_str(req, "project_id"),
            req_str(req, "scope_path"),
            req_str(req, "from_revision"),
            req_str(req, "to_revision"),
            req_str(req, "actor"),
            req_str(req, "summary"),
        ) else {
            return err_resp(RBusError::Invalid, "missing_invalidate_fields");
        };
        let space_id = opt_str(req, "space_id").unwrap_or(&caller.space_id);
        if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
            return resp;
        }
        let affected = split_csv_arg(req, "affected_paths");
        match self.context.record_relevant_edit(
            project_id, scope, affected, from_rev, to_rev, actor, summary, tick,
        ) {
            Ok(rep) => ok_resp(Value::Map(vec![
                kv("activity_id", Value::U64(rep.activity_id)),
                kv(
                    "invalidated_count",
                    Value::U64(rep.invalidated_evidence_ids.len() as u64),
                ),
                kv(
                    "unaffected_count",
                    Value::U64(rep.unaffected_evidence_ids.len() as u64),
                ),
                kv(
                    "invalidated_ids",
                    Value::List(
                        rep.invalidated_evidence_ids
                            .into_iter()
                            .map(Value::U64)
                            .collect(),
                    ),
                ),
            ])),
            Err(err) => err_resp(map_context_err(err), err.code()),
        }
    }

    pub(super) fn handle_context_handoff(
        &self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> CallResponse {
        let Ok(project_id) = req_str(req, "project_id") else {
            return err_resp(RBusError::Invalid, "missing_project_id");
        };
        match self.context.build_compact_handoff(project_id, caller) {
            Ok(h) => ok_resp(Value::Map(vec![
                kv("schema_version", sv(&h.schema_version)),
                kv("project_id", sv(&h.project_id)),
                kv("original_goal", sv(&h.original_goal)),
                kv("rendered_text", sv(&h.rendered_text)),
                kv("decisions", str_list(&h.plan_changing_decisions)),
                kv(
                    "last_verified_result",
                    h.last_verified_result.as_deref().map_or(Value::Null, sv),
                ),
                kv("conflicts", str_list(&h.conflicts_and_uncertainty)),
                kv("blockers", str_list(&h.current_blockers)),
                kv("prior_attempts", str_list(&h.prior_attempts)),
                kv(
                    "next_verification_step",
                    h.next_verification_step.as_deref().map_or(Value::Null, sv),
                ),
            ])),
            Err(err) => err_resp(map_context_err(err), err.code()),
        }
    }

    pub(super) fn handle_context_forget(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> CallResponse {
        let space_id = opt_str(req, "space_id").unwrap_or(&caller.space_id);
        if let Some(revoke) = opt_str(req, "revoke_source") {
            if let Err(resp) = self.enforce_write_scope(caller, space_id, revoke) {
                return resp;
            }
            if let Err(err) = self.context.revoke_source(revoke) {
                return err_resp(map_context_err(err), err.code());
            }
        }
        if let Some(scope) = opt_str(req, "scope_path")
            && let Err(resp) = self.enforce_write_scope(caller, space_id, scope)
        {
            return resp;
        }
        if let Some(eid) = opt_u64(req, "evidence_id")
            && let Some((ev_space, ev_src)) = self
                .context
                .get_evidence(eid)
                .map(|e| (e.space_id.clone(), e.source_ref.clone()))
            && let Err(resp) = self.enforce_write_scope(caller, &ev_space, &ev_src)
        {
            return resp;
        }
        if let Some(did) = opt_u64(req, "decision_id")
            && let Some((d_space, d_scope)) = self
                .context
                .get_decision(did)
                .map(|d| (d.space_id.clone(), d.scope_path.clone()))
            && let Err(resp) = self.enforce_write_scope(caller, &d_space, &d_scope)
        {
            return resp;
        }
        match self.context.forget_records(
            opt_str(req, "project_id"),
            opt_str(req, "scope_path"),
            opt_u64(req, "evidence_id"),
            opt_u64(req, "decision_id"),
        ) {
            Ok(removed) => ok_resp(Value::Map(vec![
                kv("ok", Value::Bool(true)),
                kv("removed_count", Value::U64(removed as u64)),
            ])),
            Err(err) => err_resp(map_context_err(err), err.code()),
        }
    }

    pub(super) fn handle_graph_link(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let mode = opt_str(req, "mode").unwrap_or("link");
        let space_id = opt_str(req, "space_id").unwrap_or(&caller.space_id);

        match mode {
            "node" => {
                let (Ok(node_id), Ok(kind_raw), Ok(label), Ok(scope), Ok(owner), Ok(prov), Ok(rev)) = (
                    req_str(req, "node_id"),
                    req_str(req, "node_kind"),
                    req_str(req, "label"),
                    req_str(req, "scope_path"),
                    req_str(req, "owner"),
                    req_str(req, "provenance"),
                    req_str(req, "revision"),
                ) else {
                    return err_resp(RBusError::Invalid, "missing_node_fields");
                };
                let Some(kind) = NodeKind::parse(kind_raw) else {
                    return err_resp(RBusError::Invalid, "invalid_node_kind");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                match self.graph.add_node(NewNodeRequest {
                    node_id: String::from(node_id),
                    kind,
                    label: String::from(label),
                    space_id: String::from(space_id),
                    scope_path: String::from(scope),
                    owner: String::from(owner),
                    provenance: String::from(prov),
                    revision: String::from(rev),
                    tick,
                }) {
                    Ok(()) => ok_resp(Value::Map(vec![
                        kv("node_id", sv(node_id)),
                        kv("kind", sv(kind.as_str())),
                    ])),
                    Err(err) => err_resp(map_graph_err(err), err.code()),
                }
            }
            "link" => {
                let (
                    Ok(from_id),
                    Ok(to_id),
                    Ok(relation),
                    Ok(kind_raw),
                    Ok(scope),
                    Ok(owner),
                    Ok(prov),
                    Ok(rev),
                ) = (
                    req_str(req, "from_node_id"),
                    req_str(req, "to_node_id"),
                    req_str(req, "relation"),
                    req_str(req, "edge_kind"),
                    req_str(req, "scope_path"),
                    req_str(req, "owner"),
                    req_str(req, "provenance"),
                    req_str(req, "revision"),
                )
                else {
                    return err_resp(RBusError::Invalid, "missing_edge_fields");
                };
                let Some(kind) = EdgeKind::parse(kind_raw) else {
                    return err_resp(RBusError::Invalid, "invalid_edge_kind");
                };
                if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                    return resp;
                }
                let confidence_pct = opt_u64(req, "confidence_pct").unwrap_or(100).min(100) as u8;
                match self.graph.add_link(NewEdgeRequest {
                    from_node_id: String::from(from_id),
                    to_node_id: String::from(to_id),
                    relation: String::from(relation),
                    kind,
                    space_id: String::from(space_id),
                    scope_path: String::from(scope),
                    owner: String::from(owner),
                    provenance: String::from(prov),
                    revision: String::from(rev),
                    confidence_pct,
                    tick,
                }) {
                    Ok(edge_id) => ok_resp(Value::Map(vec![kv("edge_id", Value::U64(edge_id))])),
                    Err(err) => err_resp(map_graph_err(err), err.code()),
                }
            }
            "correct" => {
                let Some(edge_id) = opt_u64(req, "edge_id") else {
                    return err_resp(RBusError::Invalid, "missing_edge_id");
                };
                let kind = match opt_str(req, "edge_kind") {
                    Some(k) => match EdgeKind::parse(k) {
                        Some(parsed) => Some(parsed),
                        None => return err_resp(RBusError::Invalid, "invalid_edge_kind"),
                    },
                    None => None,
                };
                let Some((e_space, e_scope)) = self
                    .graph
                    .get_edge(edge_id)
                    .map(|e| (e.space_id.clone(), e.scope_path.clone()))
                else {
                    return err_resp(RBusError::NotFound, GraphError::EdgeNotFound.code());
                };
                if let Err(resp) = self.enforce_write_scope(caller, &e_space, &e_scope) {
                    return resp;
                }
                match self.graph.correct_link(
                    edge_id,
                    CorrectEdgeRequest {
                        relation: opt_str(req, "relation").map(String::from),
                        kind,
                        provenance: opt_str(req, "provenance").map(String::from),
                        revision: opt_str(req, "revision").map(String::from),
                        valid: opt_bool(req, "valid"),
                        confidence_pct: opt_u64(req, "confidence_pct").map(|v| v.min(100) as u8),
                        tick,
                    },
                ) {
                    Ok(e) => ok_resp(Value::Map(vec![
                        kv("edge_id", Value::U64(e.edge_id)),
                        kv("kind", sv(e.kind.as_str())),
                        kv("valid", Value::Bool(e.valid)),
                    ])),
                    Err(err) => err_resp(map_graph_err(err), err.code()),
                }
            }
            _ => err_resp(RBusError::Invalid, "invalid_graph_link_mode"),
        }
    }

    pub(super) fn handle_graph_query(
        &self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> CallResponse {
        let Ok(start_node_id) = req_str(req, "start_node_id") else {
            return err_resp(RBusError::Invalid, "missing_start_node_id");
        };
        let mode = match opt_str(req, "mode").unwrap_or("bfs") {
            "bfs" => TraversalMode::Bfs,
            "dfs" => TraversalMode::Dfs,
            _ => return err_resp(RBusError::Invalid, "invalid_traversal_mode"),
        };
        let def = TraversalBounds::default();
        let res = self.graph.traverse(
            &TraversalQuery {
                start_node_id: String::from(start_node_id),
                mode,
                bounds: TraversalBounds {
                    max_depth: opt_u64(req, "max_depth")
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(def.max_depth),
                    max_visited: opt_u64(req, "max_visited")
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(def.max_visited),
                    max_results: opt_u64(req, "max_results")
                        .and_then(|v| usize::try_from(v).ok())
                        .unwrap_or(def.max_results),
                },
                include_stale: opt_bool(req, "include_stale").unwrap_or(false),
                allowed_edge_kinds: None,
                relation_filter: opt_str(req, "relation").map(String::from),
            },
            caller,
        );
        let node_ids: Vec<String> = res.nodes.iter().map(|n| n.node.node_id.clone()).collect();
        ok_resp(Value::Map(vec![
            kv("schema_version", sv(&res.schema_version)),
            kv("visited_count", Value::U64(res.visited_count as u64)),
            kv("truncated", Value::Bool(res.truncated)),
            kv("node_ids", str_list(&node_ids)),
            kv("edge_count", Value::U64(res.edges.len() as u64)),
            kv("explanations", str_list(&res.explanations)),
        ]))
    }

    pub(super) fn handle_graph_archive_preview(
        &self,
        req: &CallRequest,
        caller: &CallerAuthView,
    ) -> CallResponse {
        let Ok(project_id) = req_str(req, "project_id") else {
            return err_resp(RBusError::Invalid, "missing_project_id");
        };
        match self.graph.preview_project_archive(project_id, caller) {
            Ok(preview) => {
                let warnings: Vec<Value> = preview
                    .shared_warnings
                    .iter()
                    .map(|w| {
                        Value::Map(vec![
                            kv("resource_node_id", sv(&w.resource_node_id)),
                            kv("resource_label", sv(&w.resource_label)),
                            kv("resource_kind", sv(w.resource_kind.as_str())),
                            kv("overlapping_projects", str_list(&w.overlapping_projects)),
                            kv("auto_remove_refused", Value::Bool(w.auto_remove_refused)),
                            kv("reason", sv(&w.reason)),
                        ])
                    })
                    .collect();
                ok_resp(Value::Map(vec![
                    kv("schema_version", sv(&preview.schema_version)),
                    kv("project_id", sv(&preview.project_id)),
                    kv(
                        "auto_remove_refused",
                        Value::Bool(preview.auto_remove_refused),
                    ),
                    kv("safe_nodes", str_list(&preview.safe_to_archive_nodes)),
                    kv("shared_warnings", Value::List(warnings)),
                ]))
            }
            Err(err) => err_resp(map_graph_err(err), err.code()),
        }
    }

    pub(super) fn handle_graph_forget(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let space_id = opt_str(req, "space_id").unwrap_or(&caller.space_id);
        if let Some(edge_id) = opt_u64(req, "edge_id") {
            let Some((e_space, e_scope)) = self
                .graph
                .get_edge(edge_id)
                .map(|e| (e.space_id.clone(), e.scope_path.clone()))
            else {
                return err_resp(RBusError::NotFound, GraphError::EdgeNotFound.code());
            };
            if let Err(resp) = self.enforce_write_scope(caller, &e_space, &e_scope) {
                return resp;
            }
            return match self.graph.forget_link(edge_id) {
                Ok(()) => ok_resp(Value::Map(vec![
                    kv("ok", Value::Bool(true)),
                    kv("forgotten_edge_id", Value::U64(edge_id)),
                ])),
                Err(err) => err_resp(map_graph_err(err), err.code()),
            };
        }
        if let Some(node_id) = opt_str(req, "node_id") {
            let Some((n_space, n_scope)) = self
                .graph
                .get_node(node_id)
                .map(|n| (n.space_id.clone(), n.scope_path.clone()))
            else {
                return err_resp(RBusError::NotFound, GraphError::NodeNotFound.code());
            };
            if let Err(resp) = self.enforce_write_scope(caller, &n_space, &n_scope) {
                return resp;
            }
            return match self.graph.forget_node(node_id) {
                Ok(removed_edges) => ok_resp(Value::Map(vec![
                    kv("ok", Value::Bool(true)),
                    kv("removed_edges", Value::U64(removed_edges as u64)),
                ])),
                Err(err) => err_resp(map_graph_err(err), err.code()),
            };
        }
        if let Some(scope) = opt_str(req, "revoke_source") {
            if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                return resp;
            }
            return match self.graph.revoke_source(scope, tick) {
                Ok(rep) => ok_resp(Value::Map(vec![
                    kv("ok", Value::Bool(true)),
                    kv(
                        "invalidated_nodes",
                        Value::U64(rep.invalidated_nodes as u64),
                    ),
                    kv(
                        "invalidated_edges",
                        Value::U64(rep.invalidated_edges as u64),
                    ),
                    kv(
                        "removed_inferred_edges",
                        Value::U64(rep.removed_inferred_edges as u64),
                    ),
                ])),
                Err(err) => err_resp(map_graph_err(err), err.code()),
            };
        }
        if let Some(scope) = opt_str(req, "invalidate_source") {
            if let Err(resp) = self.enforce_write_scope(caller, space_id, scope) {
                return resp;
            }
            return match self.graph.invalidate_source_and_rebuild(scope, tick) {
                Ok(rep) => ok_resp(Value::Map(vec![
                    kv("ok", Value::Bool(true)),
                    kv(
                        "invalidated_nodes",
                        Value::U64(rep.invalidated_nodes as u64),
                    ),
                    kv(
                        "invalidated_edges",
                        Value::U64(rep.invalidated_edges as u64),
                    ),
                    kv(
                        "removed_inferred_edges",
                        Value::U64(rep.removed_inferred_edges as u64),
                    ),
                ])),
                Err(err) => err_resp(map_graph_err(err), err.code()),
            };
        }
        err_resp(RBusError::Invalid, "missing_graph_forget_target")
    }
}

const fn map_context_err(err: ContextEngineError) -> RBusError {
    match err {
        ContextEngineError::ProjectNotFound | ContextEngineError::RecordNotFound => {
            RBusError::NotFound
        }
        ContextEngineError::DuplicateProject => RBusError::Conflict,
        ContextEngineError::SelfPromotionForbidden
        | ContextEngineError::ExcludedScopeForbidden
        | ContextEngineError::CoarseTierForbidden
        | ContextEngineError::Unauthorized => RBusError::Denied,
        ContextEngineError::StoreFull => RBusError::Full,
        ContextEngineError::InvalidField | ContextEngineError::MissingVerifierProcedure => {
            RBusError::Invalid
        }
    }
}

const fn map_graph_err(err: GraphError) -> RBusError {
    match err {
        GraphError::NodeNotFound | GraphError::EdgeNotFound => RBusError::NotFound,
        GraphError::ExcludedScopeForbidden
        | GraphError::CoarseTierForbidden
        | GraphError::Unauthorized => RBusError::Denied,
        GraphError::StoreFull => RBusError::Full,
        GraphError::InvalidField | GraphError::NotAProjectNode => RBusError::Invalid,
    }
}
