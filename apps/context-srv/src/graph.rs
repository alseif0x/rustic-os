// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Bounded Typed Semantic Relation Graph (`#294`).
//!
//! Architectural invariants:
//! - **Typed nodes & provenance-bound edges:** Supports all 11 entity kinds and 4 edge
//!   attestation kinds (`Declared`, `Observed`, `Inferred`, `Disputed`) with provenance,
//!   revision, owner, validity, and integer confidence (`0..=100`).
//! - **Bounded deterministic traversal:** BFS and DFS strictly enforce `max_depth`,
//!   `max_visited`, and `max_results`, handling cycles, high fan-out, and stale claims
//!   safely without runaway loops or OOM.
//! - **Live `CallerAuthView` ACL on EVERY boundary:** Intermediate nodes, result nodes,
//!   visible edges, counts, and explanations are checked live so restricted accounts NEVER
//!   observe hidden names, paths, or hidden counts.
//! - **Read-only archive preview:** `preview_project_archive` detects shared services or
//!   dependencies across overlapping projects and flags `SharedDependencyWarning`, refusing
//!   automatic removal of shared services.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, contains_sensitive_marker, is_coarse_tier_token, is_hard_excluded_path,
    path_within_scope, redact_intent_text,
};
use rustic_rbus::normalize_workspace_path;

/// Versioned schema identifier for Semantic Relation Graph queries and snapshots (`#294`).
pub const SEMANTIC_GRAPH_SCHEMA_VERSION: &str = "rustic-semantic-graph-v1";
/// Maximum nodes stored in a bounded [`SemanticGraph`].
pub const MAX_GRAPH_NODES: usize = 2_048;
/// Maximum edges stored in a bounded [`SemanticGraph`].
pub const MAX_GRAPH_EDGES: usize = 8_192;
/// Hard safety cap on traversal depth.
pub const HARD_MAX_DEPTH: usize = 16;
/// Hard safety cap on visited nodes per traversal.
pub const HARD_MAX_VISITED: usize = 1_024;
/// Hard safety cap on returned results per traversal.
pub const HARD_MAX_RESULTS: usize = 256;
/// Maximum UTF-8 bytes in a graph label or provenance field.
pub const MAX_GRAPH_TEXT_LEN: usize = 192;

/// Fail-closed validation and access errors for [`SemanticGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GraphError {
    InvalidField,
    ExcludedScopeForbidden,
    CoarseTierForbidden,
    NodeNotFound,
    EdgeNotFound,
    NotAProjectNode,
    Unauthorized,
    StoreFull,
}

impl GraphError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidField => "graph_invalid_field",
            Self::ExcludedScopeForbidden => "graph_excluded_scope_forbidden",
            Self::CoarseTierForbidden => "graph_coarse_tier_forbidden",
            Self::NodeNotFound => "graph_node_not_found",
            Self::EdgeNotFound => "graph_edge_not_found",
            Self::NotAProjectNode => "graph_not_a_project_node",
            Self::Unauthorized => "graph_unauthorized",
            Self::StoreFull => "graph_store_full",
        }
    }
}

/// Eleven typed entity kinds represented in [`SemanticGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    Person,
    Goal,
    Project,
    Document,
    Application,
    Service,
    Agent,
    Device,
    Decision,
    Dependency,
    Outcome,
}

impl NodeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Goal => "goal",
            Self::Project => "project",
            Self::Document => "document",
            Self::Application => "application",
            Self::Service => "service",
            Self::Agent => "agent",
            Self::Device => "device",
            Self::Decision => "decision",
            Self::Dependency => "dependency",
            Self::Outcome => "outcome",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "person" => Some(Self::Person),
            "goal" => Some(Self::Goal),
            "project" => Some(Self::Project),
            "document" => Some(Self::Document),
            "application" => Some(Self::Application),
            "service" => Some(Self::Service),
            "agent" => Some(Self::Agent),
            "device" => Some(Self::Device),
            "decision" => Some(Self::Decision),
            "dependency" => Some(Self::Dependency),
            "outcome" => Some(Self::Outcome),
            _ => None,
        }
    }

    const fn is_shareable_resource(self) -> bool {
        matches!(
            self,
            Self::Service | Self::Dependency | Self::Application | Self::Device
        )
    }
}

/// Four epistemological relation edge classes (`#294`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeKind {
    Declared,
    Observed,
    Inferred,
    Disputed,
}

impl EdgeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Observed => "observed",
            Self::Inferred => "inferred",
            Self::Disputed => "disputed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "declared" => Some(Self::Declared),
            "observed" => Some(Self::Observed),
            "inferred" => Some(Self::Inferred),
            "disputed" => Some(Self::Disputed),
            _ => None,
        }
    }
}

/// Versioned typed node in [`SemanticGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationNode {
    pub schema_version: String,
    pub node_id: String,
    pub kind: NodeKind,
    pub label: String,
    pub space_id: String,
    pub scope_path: String,
    pub owner: String,
    pub provenance: String,
    pub revision: String,
    pub valid: bool,
    pub created_tick: u64,
    pub updated_tick: u64,
}

/// Versioned directed typed edge with provenance, revision, owner, validity, and confidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationEdge {
    pub schema_version: String,
    pub edge_id: u64,
    pub from_node_id: String,
    pub to_node_id: String,
    pub relation: String,
    pub kind: EdgeKind,
    pub space_id: String,
    pub scope_path: String,
    pub owner: String,
    pub provenance: String,
    pub revision: String,
    pub valid: bool,
    pub confidence_pct: u8,
    pub created_tick: u64,
    pub updated_tick: u64,
}

/// Input parameters for [`SemanticGraph::add_node`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewNodeRequest {
    pub node_id: String,
    pub kind: NodeKind,
    pub label: String,
    pub space_id: String,
    pub scope_path: String,
    pub owner: String,
    pub provenance: String,
    pub revision: String,
    pub tick: u64,
}

/// Input parameters for [`SemanticGraph::add_link`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEdgeRequest {
    pub from_node_id: String,
    pub to_node_id: String,
    pub relation: String,
    pub kind: EdgeKind,
    pub space_id: String,
    pub scope_path: String,
    pub owner: String,
    pub provenance: String,
    pub revision: String,
    pub confidence_pct: u8,
    pub tick: u64,
}

/// Update parameters for [`SemanticGraph::correct_link`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrectEdgeRequest {
    pub relation: Option<String>,
    pub kind: Option<EdgeKind>,
    pub provenance: Option<String>,
    pub revision: Option<String>,
    pub valid: Option<bool>,
    pub confidence_pct: Option<u8>,
    pub tick: u64,
}

/// Deterministic traversal order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraversalMode {
    Bfs,
    Dfs,
}

/// Strict upper bounds preventing cycle loops or fan-out OOM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraversalBounds {
    pub max_depth: usize,
    pub max_visited: usize,
    pub max_results: usize,
}

impl Default for TraversalBounds {
    fn default() -> Self {
        Self {
            max_depth: 6,
            max_visited: 128,
            max_results: 64,
        }
    }
}

/// Parameters for [`SemanticGraph::traverse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraversalQuery {
    pub start_node_id: String,
    pub mode: TraversalMode,
    pub bounds: TraversalBounds,
    pub include_stale: bool,
    pub allowed_edge_kinds: Option<Vec<EdgeKind>>,
    pub relation_filter: Option<String>,
}

/// Single authorized node yielded by bounded traversal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraversedNode {
    pub node: RelationNode,
    pub depth: usize,
    pub stale: bool,
}

/// Result of [`SemanticGraph::traverse`], strictly containing ONLY authorized entities & counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraversalResult {
    pub schema_version: String,
    pub visited_count: usize,
    pub truncated: bool,
    pub nodes: Vec<TraversedNode>,
    pub edges: Vec<RelationEdge>,
    pub explanations: Vec<String>,
}

/// Warning emitted by [`SemanticGraph::preview_project_archive`] when a service or resource is
/// referenced by overlapping active projects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedDependencyWarning {
    pub resource_node_id: String,
    pub resource_label: String,
    pub resource_kind: NodeKind,
    pub overlapping_projects: Vec<String>,
    pub auto_remove_refused: bool,
    pub reason: String,
}

/// Read-only archive impact preview for a project (`#294`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivePreview {
    pub schema_version: String,
    pub project_id: String,
    pub auto_remove_refused: bool,
    pub safe_to_archive_nodes: Vec<String>,
    pub shared_warnings: Vec<SharedDependencyWarning>,
}

/// Report returned by [`SemanticGraph::invalidate_source_and_rebuild`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InvalidateRebuildReport {
    pub invalidated_nodes: usize,
    pub invalidated_edges: usize,
    pub removed_inferred_edges: usize,
    pub rebuilt_adjacency_entries: usize,
}

/// Bounded `#![no_std]` Semantic Relation Graph (`#294`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SemanticGraph {
    next_edge_id: u64,
    nodes: BTreeMap<String, RelationNode>,
    edges: BTreeMap<u64, RelationEdge>,
    outgoing: BTreeMap<String, Vec<u64>>,
    incoming: BTreeMap<String, Vec<u64>>,
    revoked_scopes: BTreeSet<String>,
}

impl SemanticGraph {
    pub const fn new() -> Self {
        Self {
            next_edge_id: 1,
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            revoked_scopes: BTreeSet::new(),
        }
    }

    /// Inserts or updates a versioned [`RelationNode`].
    pub fn add_node(&mut self, req: NewNodeRequest) -> Result<(), GraphError> {
        let node_id = validate_ident(&req.node_id)?;
        let space_id = validate_ident(&req.space_id)?;
        let scope_path = validate_safe_scope(&req.scope_path)?;
        let label = sanitize_text(&req.label)?;
        let owner = validate_ident(&req.owner)?;
        let provenance = sanitize_text(&req.provenance)?;
        let revision = sanitize_text(&req.revision)?;

        if !self.nodes.contains_key(&node_id) && self.nodes.len() >= MAX_GRAPH_NODES {
            return Err(GraphError::StoreFull);
        }
        let created_tick = self
            .nodes
            .get(&node_id)
            .map_or(req.tick, |n| n.created_tick);
        self.nodes.insert(
            node_id.clone(),
            RelationNode {
                schema_version: String::from(SEMANTIC_GRAPH_SCHEMA_VERSION),
                node_id,
                kind: req.kind,
                label,
                space_id,
                scope_path,
                owner,
                provenance,
                revision,
                valid: true,
                created_tick,
                updated_tick: req.tick,
            },
        );
        Ok(())
    }

    /// Adds a directed [`RelationEdge`] between two existing nodes and indexes it deterministically.
    pub fn add_link(&mut self, req: NewEdgeRequest) -> Result<u64, GraphError> {
        if self.edges.len() >= MAX_GRAPH_EDGES {
            return Err(GraphError::StoreFull);
        }
        let from_id = validate_ident(&req.from_node_id)?;
        let to_id = validate_ident(&req.to_node_id)?;
        if !self.nodes.contains_key(&from_id) || !self.nodes.contains_key(&to_id) {
            return Err(GraphError::NodeNotFound);
        }
        let space_id = validate_ident(&req.space_id)?;
        let scope_path = validate_safe_scope(&req.scope_path)?;
        let relation = validate_ident(&req.relation)?;
        let owner = validate_ident(&req.owner)?;
        let provenance = sanitize_text(&req.provenance)?;
        let revision = sanitize_text(&req.revision)?;
        let confidence_pct = req.confidence_pct.min(100);

        let edge_id = self.next_edge_id;
        self.next_edge_id = self.next_edge_id.saturating_add(1);

        let edge = RelationEdge {
            schema_version: String::from(SEMANTIC_GRAPH_SCHEMA_VERSION),
            edge_id,
            from_node_id: from_id.clone(),
            to_node_id: to_id.clone(),
            relation,
            kind: req.kind,
            space_id,
            scope_path,
            owner,
            provenance,
            revision,
            valid: true,
            confidence_pct,
            created_tick: req.tick,
            updated_tick: req.tick,
        };
        self.edges.insert(edge_id, edge);
        self.outgoing.entry(from_id).or_default().push(edge_id);
        self.incoming.entry(to_id).or_default().push(edge_id);
        Ok(edge_id)
    }

    /// Corrects an existing edge's relation, attestation kind, provenance, revision, validity,
    /// or confidence score.
    pub fn correct_link(
        &mut self,
        edge_id: u64,
        update: CorrectEdgeRequest,
    ) -> Result<&RelationEdge, GraphError> {
        let new_rel = update.relation.as_deref().map(validate_ident).transpose()?;
        let new_prov = update
            .provenance
            .as_deref()
            .map(sanitize_text)
            .transpose()?;
        let new_rev = update.revision.as_deref().map(sanitize_text).transpose()?;

        let edge = self
            .edges
            .get_mut(&edge_id)
            .ok_or(GraphError::EdgeNotFound)?;
        if let Some(rel) = new_rel {
            edge.relation = rel;
        }
        if let Some(kind) = update.kind {
            edge.kind = kind;
        }
        if let Some(prov) = new_prov {
            edge.provenance = prov;
        }
        if let Some(rev) = new_rev {
            edge.revision = rev;
        }
        if let Some(valid) = update.valid {
            edge.valid = valid;
        }
        if let Some(conf) = update.confidence_pct {
            edge.confidence_pct = conf.min(100);
        }
        edge.updated_tick = edge.updated_tick.max(update.tick);
        Ok(edge)
    }

    /// Permanently deletes an edge and removes it from adjacency indexes.
    pub fn forget_link(&mut self, edge_id: u64) -> Result<(), GraphError> {
        let edge = self
            .edges
            .remove(&edge_id)
            .ok_or(GraphError::EdgeNotFound)?;
        if let Some(list) = self.outgoing.get_mut(&edge.from_node_id) {
            list.retain(|id| *id != edge_id);
        }
        if let Some(list) = self.incoming.get_mut(&edge.to_node_id) {
            list.retain(|id| *id != edge_id);
        }
        Ok(())
    }

    /// Permanently deletes a node and all incident edges.
    pub fn forget_node(&mut self, node_id: &str) -> Result<usize, GraphError> {
        if self.nodes.remove(node_id).is_none() {
            return Err(GraphError::NodeNotFound);
        }
        let incident: Vec<u64> = self
            .edges
            .values()
            .filter(|e| e.from_node_id == node_id || e.to_node_id == node_id)
            .map(|e| e.edge_id)
            .collect();
        let removed_edges = incident.len();
        for eid in incident {
            let _ = self.forget_link(eid);
        }
        self.outgoing.remove(node_id);
        self.incoming.remove(node_id);
        Ok(removed_edges)
    }

    /// Marks nodes and edges matching `source_scope` invalid, drops stale `Inferred` edges
    /// grounded in invalidated nodes/sources, and rebuilds deterministic adjacency indexes.
    pub fn invalidate_source_and_rebuild(
        &mut self,
        source_scope: &str,
        now_tick: u64,
    ) -> Result<InvalidateRebuildReport, GraphError> {
        let norm = normalize_workspace_path(source_scope).map_err(|_| GraphError::InvalidField)?;
        let mut report = InvalidateRebuildReport::default();
        let mut invalidated_node_ids = BTreeSet::new();

        for node in self.nodes.values_mut() {
            if matches_scope_or_provenance(&node.scope_path, &node.provenance, &norm) && node.valid
            {
                node.valid = false;
                node.updated_tick = node.updated_tick.max(now_tick);
                report.invalidated_nodes += 1;
                invalidated_node_ids.insert(node.node_id.clone());
            } else if !node.valid {
                invalidated_node_ids.insert(node.node_id.clone());
            }
        }

        let mut drop_inferred = Vec::new();
        for edge in self.edges.values_mut() {
            let touches_source =
                matches_scope_or_provenance(&edge.scope_path, &edge.provenance, &norm);
            let touches_invalid_node = invalidated_node_ids.contains(&edge.from_node_id)
                || invalidated_node_ids.contains(&edge.to_node_id);
            if touches_source || touches_invalid_node {
                if edge.kind == EdgeKind::Inferred {
                    drop_inferred.push(edge.edge_id);
                } else if edge.valid {
                    edge.valid = false;
                    edge.updated_tick = edge.updated_tick.max(now_tick);
                    report.invalidated_edges += 1;
                }
            }
        }

        for eid in drop_inferred {
            if self.edges.remove(&eid).is_some() {
                report.removed_inferred_edges += 1;
            }
        }

        report.rebuilt_adjacency_entries = self.rebuild_adjacency();
        Ok(report)
    }

    /// Revokes a source scope so restricted or subsequent queries observe ZERO trace of it.
    pub fn revoke_source(
        &mut self,
        source_scope: &str,
        now_tick: u64,
    ) -> Result<InvalidateRebuildReport, GraphError> {
        let norm = normalize_workspace_path(source_scope).map_err(|_| GraphError::InvalidField)?;
        self.revoked_scopes.insert(norm.clone());
        self.invalidate_source_and_rebuild(&norm, now_tick)
    }

    /// Performs bounded deterministic BFS/DFS traversal enforcing live `CallerAuthView` ACL on
    /// EVERY intermediate node, result node, edge, count, and explanation.
    pub fn traverse(&self, query: &TraversalQuery, caller: &CallerAuthView) -> TraversalResult {
        let max_depth = query.bounds.max_depth.min(HARD_MAX_DEPTH);
        let max_visited = query.bounds.max_visited.clamp(1, HARD_MAX_VISITED);
        let max_results = query.bounds.max_results.clamp(1, HARD_MAX_RESULTS);

        let Some(start) = self.nodes.get(&query.start_node_id) else {
            return empty_traversal();
        };
        if !self.caller_can_see_node(caller, start) {
            return empty_traversal();
        }
        if !query.include_stale && !start.valid {
            return empty_traversal();
        }

        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut nodes_out: Vec<TraversedNode> = Vec::new();
        let mut edges_out: Vec<RelationEdge> = Vec::new();
        let mut explanations: Vec<String> = Vec::new();
        let mut truncated = false;

        visited.insert(start.node_id.clone());
        let mut frontier: VecDeque<(String, usize)> = VecDeque::new();
        frontier.push_back((start.node_id.clone(), 0));

        while let Some((curr_id, depth)) = match query.mode {
            TraversalMode::Bfs => frontier.pop_front(),
            TraversalMode::Dfs => frontier.pop_back(),
        } {
            let Some(curr_node) = self.nodes.get(&curr_id) else {
                continue;
            };
            if nodes_out.len() >= max_results {
                truncated = true;
                break;
            }
            nodes_out.push(TraversedNode {
                node: curr_node.clone(),
                depth,
                stale: !curr_node.valid,
            });

            if depth >= max_depth {
                continue;
            }

            let mut outgoing_edges: Vec<&RelationEdge> = self
                .outgoing
                .get(&curr_id)
                .into_iter()
                .flatten()
                .filter_map(|eid| self.edges.get(eid))
                .filter(|edge| self.edge_visible_for_query(edge, query, caller))
                .collect();
            outgoing_edges.sort_by(|a, b| {
                a.to_node_id
                    .cmp(&b.to_node_id)
                    .then_with(|| a.edge_id.cmp(&b.edge_id))
            });

            // For DFS stack ordering, push in reverse sorted order so lowest target pops first.
            if query.mode == TraversalMode::Dfs {
                outgoing_edges.reverse();
            }

            for edge in outgoing_edges {
                let Some(next_node) = self.nodes.get(&edge.to_node_id) else {
                    continue;
                };
                // Live ACL check on EVERY intermediate/target node BEFORE visiting or counting!
                if !self.caller_can_see_node(caller, next_node) {
                    continue;
                }
                if !query.include_stale && !next_node.valid {
                    continue;
                }
                if edges_out.len() < max_results {
                    edges_out.push(edge.clone());
                    let stale_note = if !edge.valid || !next_node.valid {
                        " [stale]"
                    } else {
                        ""
                    };
                    explanations.push(format!(
                        "{} --[{} ({}, {}%)]--> {}{}",
                        curr_node.label,
                        edge.relation,
                        edge.kind.as_str(),
                        edge.confidence_pct,
                        next_node.label,
                        stale_note
                    ));
                } else {
                    truncated = true;
                }

                if visited.contains(&next_node.node_id) {
                    continue;
                }
                if visited.len() >= max_visited {
                    truncated = true;
                    continue;
                }
                visited.insert(next_node.node_id.clone());
                frontier.push_back((next_node.node_id.clone(), depth + 1));
            }
        }

        TraversalResult {
            schema_version: String::from(SEMANTIC_GRAPH_SCHEMA_VERSION),
            visited_count: visited.len(),
            truncated,
            nodes: nodes_out,
            edges: edges_out,
            explanations,
        }
    }

    /// Read-only archive preview for `project_id`:
    /// - Detects services/dependencies/resources shared with ANY overlapping active project.
    /// - Flags [`SharedDependencyWarning`] and refuses automatic removal of shared services
    ///   (`auto_remove_refused: true`) while never leaking hidden unauthorized project names.
    pub fn preview_project_archive(
        &self,
        project_id: &str,
        caller: &CallerAuthView,
    ) -> Result<ArchivePreview, GraphError> {
        let proj = self.nodes.get(project_id).ok_or(GraphError::NodeNotFound)?;
        if !self.caller_can_see_node(caller, proj) {
            return Err(GraphError::Unauthorized);
        }
        if proj.kind != NodeKind::Project {
            return Err(GraphError::NotAProjectNode);
        }

        // Bounded BFS from project node over authorized valid edges.
        let traversed = self.traverse(
            &TraversalQuery {
                start_node_id: String::from(project_id),
                mode: TraversalMode::Bfs,
                bounds: TraversalBounds {
                    max_depth: 4,
                    max_visited: 256,
                    max_results: 256,
                },
                include_stale: false,
                allowed_edge_kinds: None,
                relation_filter: None,
            },
            caller,
        );

        let mut safe_to_archive_nodes = Vec::new();
        let mut shared_warnings = Vec::new();

        for item in &traversed.nodes {
            if item.node.node_id == project_id {
                continue;
            }
            if !item.node.kind.is_shareable_resource() {
                safe_to_archive_nodes.push(item.node.node_id.clone());
                continue;
            }

            let mut visible_overlapping = BTreeSet::new();
            let mut has_any_overlap = false;

            // Check valid incoming edges (up to 2 hops, e.g. Project -> Dependency -> Service)
            // for any other active Project referencing this resource.
            let mut reverse_q: VecDeque<(String, usize, bool)> = VecDeque::new();
            let mut seen_rev: BTreeSet<String> = BTreeSet::new();
            seen_rev.insert(item.node.node_id.clone());
            reverse_q.push_back((item.node.node_id.clone(), 0, true));
            while let Some((cur_id, rev_depth, path_vis)) = reverse_q.pop_front() {
                if rev_depth >= 2 {
                    continue;
                }
                let Some(in_edges) = self.incoming.get(&cur_id) else {
                    continue;
                };
                for eid in in_edges {
                    let Some(edge) = self.edges.get(eid) else {
                        continue;
                    };
                    if !edge.valid || edge.from_node_id == project_id {
                        continue;
                    }
                    let Some(other) = self.nodes.get(&edge.from_node_id) else {
                        continue;
                    };
                    if !other.valid {
                        continue;
                    }
                    let vis_here = path_vis
                        && self.caller_can_see_edge(caller, edge)
                        && self.caller_can_see_node(caller, other);
                    if other.kind == NodeKind::Project {
                        has_any_overlap = true;
                        if vis_here {
                            visible_overlapping.insert(other.node_id.clone());
                        }
                    } else if seen_rev.insert(other.node_id.clone()) {
                        reverse_q.push_back((other.node_id.clone(), rev_depth + 1, vis_here));
                    }
                }
            }

            if has_any_overlap {
                let overlapping_projects: Vec<String> = visible_overlapping.into_iter().collect();
                let reason = if overlapping_projects.is_empty() {
                    format!(
                        "Resource '{}' is shared with another active project; automatic removal refused.",
                        item.node.label
                    )
                } else {
                    format!(
                        "Resource '{}' is shared with active project(s) [{}]; automatic removal refused.",
                        item.node.label,
                        overlapping_projects.join(", ")
                    )
                };
                shared_warnings.push(SharedDependencyWarning {
                    resource_node_id: item.node.node_id.clone(),
                    resource_label: item.node.label.clone(),
                    resource_kind: item.node.kind,
                    overlapping_projects,
                    auto_remove_refused: true,
                    reason,
                });
            } else {
                safe_to_archive_nodes.push(item.node.node_id.clone());
            }
        }

        let auto_remove_refused = !shared_warnings.is_empty();
        Ok(ArchivePreview {
            schema_version: String::from(SEMANTIC_GRAPH_SCHEMA_VERSION),
            project_id: String::from(project_id),
            auto_remove_refused,
            safe_to_archive_nodes,
            shared_warnings,
        })
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn get_node(&self, node_id: &str) -> Option<&RelationNode> {
        self.nodes.get(node_id)
    }

    pub fn get_edge(&self, edge_id: u64) -> Option<&RelationEdge> {
        self.edges.get(&edge_id)
    }

    fn rebuild_adjacency(&mut self) -> usize {
        self.outgoing.clear();
        self.incoming.clear();
        let mut count = 0usize;
        for (&eid, edge) in &self.edges {
            self.outgoing
                .entry(edge.from_node_id.clone())
                .or_default()
                .push(eid);
            self.incoming
                .entry(edge.to_node_id.clone())
                .or_default()
                .push(eid);
            count += 1;
        }
        count
    }

    fn edge_visible_for_query(
        &self,
        edge: &RelationEdge,
        query: &TraversalQuery,
        caller: &CallerAuthView,
    ) -> bool {
        if !query.include_stale && !edge.valid {
            return false;
        }
        if let Some(ref allowed) = query.allowed_edge_kinds
            && !allowed.contains(&edge.kind)
        {
            return false;
        }
        if let Some(ref rel) = query.relation_filter
            && &edge.relation != rel
        {
            return false;
        }
        self.caller_can_see_edge(caller, edge)
    }

    fn caller_can_see_node(&self, caller: &CallerAuthView, node: &RelationNode) -> bool {
        caller_authorizes(
            caller,
            &node.space_id,
            &node.scope_path,
            &self.revoked_scopes,
        )
    }

    fn caller_can_see_edge(&self, caller: &CallerAuthView, edge: &RelationEdge) -> bool {
        caller_authorizes(
            caller,
            &edge.space_id,
            &edge.scope_path,
            &self.revoked_scopes,
        )
    }
}

fn empty_traversal() -> TraversalResult {
    TraversalResult {
        schema_version: String::from(SEMANTIC_GRAPH_SCHEMA_VERSION),
        visited_count: 0,
        truncated: false,
        nodes: Vec::new(),
        edges: Vec::new(),
        explanations: Vec::new(),
    }
}

fn matches_scope_or_provenance(scope_path: &str, provenance: &str, norm_source: &str) -> bool {
    if path_within_scope(scope_path, norm_source) {
        return true;
    }
    normalize_workspace_path(provenance)
        .ok()
        .is_some_and(|p| path_within_scope(&p, norm_source))
}

fn caller_authorizes(
    caller: &CallerAuthView,
    space_id: &str,
    norm_path: &str,
    revoked_scopes: &BTreeSet<String>,
) -> bool {
    if caller.space_id != space_id {
        return false;
    }
    if is_hard_excluded_path(norm_path).is_some() {
        return false;
    }
    if revoked_scopes
        .iter()
        .any(|rev| path_within_scope(norm_path, rev))
    {
        return false;
    }
    if caller.is_admin && caller.authorized_scopes.is_empty() {
        return true;
    }
    caller.authorized_scopes.iter().any(|raw| {
        normalize_workspace_path(raw)
            .ok()
            .is_some_and(|scope| scope != "/" && path_within_scope(norm_path, &scope))
    })
}

fn validate_ident(raw: &str) -> Result<String, GraphError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(GraphError::InvalidField);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(GraphError::CoarseTierForbidden);
    }
    if contains_sensitive_marker(trimmed, &[]) {
        return Err(GraphError::ExcludedScopeForbidden);
    }
    Ok(String::from(trimmed))
}

fn validate_safe_scope(raw: &str) -> Result<String, GraphError> {
    let trimmed = raw.trim();
    if is_coarse_tier_token(trimmed) {
        return Err(GraphError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| GraphError::InvalidField)?;
    if norm == "/" {
        return Err(GraphError::InvalidField);
    }
    if is_hard_excluded_path(&norm).is_some() || contains_sensitive_marker(&norm, &[]) {
        return Err(GraphError::ExcludedScopeForbidden);
    }
    Ok(norm)
}

fn sanitize_text(raw: &str) -> Result<String, GraphError> {
    let cleaned = redact_intent_text(raw.trim());
    let mut out = String::with_capacity(cleaned.len().min(MAX_GRAPH_TEXT_LEN));
    for ch in cleaned.chars() {
        if out.len() + ch.len_utf8() > MAX_GRAPH_TEXT_LEN {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    if out.trim().is_empty() {
        return Err(GraphError::InvalidField);
    }
    Ok(out)
}
