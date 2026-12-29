// SPDX-License-Identifier: Apache-2.0
//! Deterministic rule-based bounded action-graph solver, cycle detector, ambiguity resolver,
//! unsatisfiable-constraint trade-off advisor, and SHA-256 plan digest calculator (`#264`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::intent::is_coarse_tier_token;
use crate::living_objects::{
    ExecutionLocation, LIVING_OBJECTS_MAX_SCHEMA_VERSION, LIVING_OBJECTS_MIN_SCHEMA_VERSION,
    LivingActionGrant, LivingObjectRegistry,
};

use super::{
    ActionEffectKind, ActionNode, DisambiguationChoice, ExecutionPlan, GoalConstraints, GoalInput,
    INTENT_PLANNER_SCHEMA, InformationFlow, IntentGoal, LocalityPolicy, MAX_ACTION_NODES,
    MAX_PLAN_STEPS, MAX_SOLVER_EXPANSIONS, PlanError, PlanStep, StructuredGoalForm,
    TradeoffAlternative, check_untrusted_nl_authority, clean_goal_text, validate_safe_scope_path,
};

/// Computes the deterministic SHA-256 `plan_digest` pinned to
/// `(schema_version, goal, steps, input_revisions, handler_versions)`.
pub fn compute_intent_plan_digest(
    goal_id: &str,
    goal_title: &str,
    locality: LocalityPolicy,
    inference_enabled: bool,
    steps: &[PlanStep],
    input_revisions: &[(String, String)],
    handler_versions: &[(String, String)],
) -> [u8; 32] {
    let mut canonical = String::new();
    let _ = writeln!(
        canonical,
        "{INTENT_PLANNER_SCHEMA}\ngoal_id={}\ngoal_title={}\nlocality={}\ninference_enabled={}\nsteps={}",
        clean_goal_text(goal_id),
        clean_goal_text(goal_title),
        locality.as_str(),
        inference_enabled,
        steps.len()
    );
    for step in steps {
        let _ = writeln!(
            canonical,
            "step[{}]:id={} node={} handler={}@{} action={} effect={} loc={} cost={} bytes={} quality={:?} key={}",
            step.step_index,
            step.step_id,
            step.node_id,
            step.handler_id,
            step.handler_version,
            step.action_id,
            step.effect_kind.as_str(),
            step.execution_location.as_str(),
            step.estimated_cost_minor,
            step.estimated_output_bytes,
            step.achieved_quality_pct,
            step.idempotency_key
        );
    }
    let mut sorted_inputs = input_revisions.to_vec();
    sorted_inputs.sort();
    for (path, rev) in &sorted_inputs {
        let _ = writeln!(canonical, "input_rev:{path}={rev}");
    }
    let mut sorted_handlers = handler_versions.to_vec();
    sorted_handlers.sort();
    for (hid, ver) in &sorted_handlers {
        let _ = writeln!(canonical, "handler_ver:{hid}={ver}");
    }
    sha256(canonical.as_bytes())
}

/// Deterministic rule-based bounded action-graph solver (`#264`).
///
/// Enforces:
/// - Structured manual-first form requirement (NL proposals fail closed until confirmed);
/// - Live permission, locality, resource, inference, and effect-class filtering;
/// - Explicit cycle detection (`PlanError::CycleDetected`);
/// - Explicit ambiguity detection (`PlanError::AmbiguousGoal` with concrete choices);
/// - Explicit unsatisfiable-constraint trade-off explanation (NEVER silently falls back
///   to uploading to an external link!).
pub fn plan_goal(
    goal: &IntentGoal,
    registry: &LivingObjectRegistry,
    nodes: &[ActionNode],
    grant: &LivingActionGrant,
) -> Result<ExecutionPlan, PlanError> {
    if goal.schema_version != INTENT_PLANNER_SCHEMA {
        return Err(PlanError::InvalidGoal {
            detail: format!("unsupported schema '{}'", goal.schema_version),
        });
    }

    let form = match &goal.input {
        GoalInput::NaturalLanguageProposal(nl) => {
            check_untrusted_nl_authority(&nl.proposal_id, &nl.raw_text)?;
            return Err(PlanError::UnconfirmedNaturalLanguageProposal {
                proposal_id: clean_goal_text(&nl.proposal_id),
                reason: String::from(
                    "natural-language text is an untrusted proposal and cannot be planned or executed until explicitly converted and confirmed as a structured form",
                ),
            });
        }
        GoalInput::StructuredForm(form) => form,
    };

    if !form.confirmed_by_human {
        return Err(PlanError::UnconfirmedNaturalLanguageProposal {
            proposal_id: clean_goal_text(&form.goal_id),
            reason: String::from(
                "structured goal form has confirmed_by_human=false; explicit human confirmation is required before planning",
            ),
        });
    }

    validate_structured_form(form)?;

    if nodes.is_empty() || nodes.len() > MAX_ACTION_NODES {
        return Err(PlanError::InvalidGoal {
            detail: format!(
                "action graph must contain 1..={MAX_ACTION_NODES} nodes (got {})",
                nodes.len()
            ),
        });
    }

    // 1. Validate handler registration and detect explicit or artifact-level cycles first.
    let mut node_by_id: BTreeMap<&str, &ActionNode> = BTreeMap::new();
    for node in nodes {
        if node.node_id.trim().is_empty()
            || node.consumes_artifact.trim().is_empty()
            || node.produces_artifact.trim().is_empty()
        {
            return Err(PlanError::InvalidGoal {
                detail: String::from("action node missing node_id or artifact types"),
            });
        }
        if node_by_id.insert(node.node_id.as_str(), node).is_some() {
            return Err(PlanError::InvalidGoal {
                detail: format!("duplicate action node '{}'", node.node_id),
            });
        }
        let Some(reg_handler) = registry.get_handler(&node.handler_id) else {
            return Err(PlanError::HandlerNotRegistered {
                handler_id: node.handler_id.clone(),
            });
        };
        if !(LIVING_OBJECTS_MIN_SCHEMA_VERSION..=LIVING_OBJECTS_MAX_SCHEMA_VERSION)
            .contains(&reg_handler.schema_version)
        {
            return Err(PlanError::InvalidGoal {
                detail: format!(
                    "handler '{}' has incompatible schema version",
                    node.handler_id
                ),
            });
        }
    }

    detect_graph_cycles(nodes)?;

    // 2. Filter nodes by live permissions, locality, inference, memory, and send separation.
    let mut eligible: Vec<&ActionNode> = Vec::new();
    let mut rejected_permission = 0usize;
    let mut rejected_external_fallback = 0usize;
    let mut rejected_inference = 0usize;
    let mut rejected_memory = 0usize;

    for node in nodes {
        if !form.inference_enabled && node.requires_inference {
            rejected_inference += 1;
            continue;
        }
        if form.locality == LocalityPolicy::LocalOnly
            && (node.execution_location == ExecutionLocation::RemoteModelEnrichment
                || node.requires_network
                || node.effect_kind == ActionEffectKind::ExternalUpload)
        {
            rejected_external_fallback += 1;
            continue;
        }
        if !form.allow_external_send && node.effect_kind == ActionEffectKind::ExternalSend {
            rejected_external_fallback += 1;
            continue;
        }
        if node.estimated_memory_bytes > form.constraints.max_memory_bytes {
            rejected_memory += 1;
            continue;
        }
        if !node_authorized(node, form, grant) {
            rejected_permission += 1;
            continue;
        }
        eligible.push(node);
    }

    // Sort deterministically by (node_id, handler_id) so search order is reproducible.
    eligible.sort_by(|a, b| {
        a.node_id
            .cmp(&b.node_id)
            .then_with(|| a.handler_id.cmp(&b.handler_id))
    });

    // 3. Bounded forward-chaining search from input_artifact_type -> target_artifact_type.
    let max_depth = form.constraints.max_steps.clamp(1, MAX_PLAN_STEPS);
    let mut raw_paths: Vec<Vec<&ActionNode>> = Vec::new();
    let mut expansions = 0usize;
    let mut cur_path: Vec<&ActionNode> = Vec::new();
    let mut visited_artifacts: BTreeSet<&str> = BTreeSet::new();
    visited_artifacts.insert(form.input_artifact_type.as_str());

    dfs_find_paths(
        form.input_artifact_type.as_str(),
        form.target_artifact_type.as_str(),
        &eligible,
        max_depth,
        &mut expansions,
        &mut cur_path,
        &mut visited_artifacts,
        &mut raw_paths,
    )?;

    if raw_paths.is_empty() {
        if rejected_permission > 0 && eligible.is_empty() {
            return Err(PlanError::PermissionDenied {
                detail: format!(
                    "no candidate handler authorized for goal '{}' ({rejected_permission} denied by live grant)",
                    form.goal_id
                ),
            });
        }
        return Err(build_unsatisfiable_error(
            form,
            &[],
            rejected_external_fallback,
            rejected_inference,
            rejected_memory,
            rejected_permission,
        ));
    }

    // 4. Evaluate cost, output size, and quality constraints across candidate paths.
    let mut valid_paths: Vec<Vec<&ActionNode>> = Vec::new();
    let mut constraint_failures: Vec<String> = Vec::new();

    for path in &raw_paths {
        if let Err(reason) = check_path_constraints(path, &form.constraints) {
            constraint_failures.push(reason);
        } else {
            valid_paths.push(path.clone());
        }
    }

    if valid_paths.is_empty() {
        return Err(build_unsatisfiable_error(
            form,
            &constraint_failures,
            rejected_external_fallback,
            rejected_inference,
            rejected_memory,
            rejected_permission,
        ));
    }

    // 5. Resolve ambiguity explicitly (never silently guess between competing valid routes!).
    let chosen_path = select_unambiguous_path(form, &valid_paths)?;

    // 6. Materialize ExecutionPlan with content-addressed digest pinned to revisions & versions.
    build_execution_plan(form, registry, &chosen_path)
}

fn validate_structured_form(form: &StructuredGoalForm) -> Result<(), PlanError> {
    if clean_goal_text(&form.goal_id).is_empty()
        || clean_goal_text(&form.title).is_empty()
        || clean_goal_text(&form.input_artifact_type).is_empty()
        || clean_goal_text(&form.target_artifact_type).is_empty()
    {
        return Err(PlanError::InvalidGoal {
            detail: String::from(
                "goal_id, title, input_artifact_type, and target_artifact_type must be non-empty",
            ),
        });
    }
    if form.input_paths.is_empty() {
        return Err(PlanError::InvalidGoal {
            detail: String::from("input_paths must list at least one scoped input object"),
        });
    }
    for path in &form.input_paths {
        let _ = validate_safe_scope_path(path)?;
    }
    let out_scope = validate_safe_scope_path(&form.output_branch_scope)?;
    if !out_scope.starts_with("/missions/") {
        return Err(PlanError::InvalidGoal {
            detail: String::from("output_branch_scope must reside inside /missions/<id>/..."),
        });
    }
    if form.constraints.max_steps == 0 || form.constraints.max_steps > MAX_PLAN_STEPS {
        return Err(PlanError::InvalidGoal {
            detail: format!("max_steps must be in 1..={MAX_PLAN_STEPS}"),
        });
    }
    if let Some(q) = form.constraints.min_quality_pct
        && (q == 0 || q > 100)
    {
        return Err(PlanError::InvalidGoal {
            detail: String::from("min_quality_pct must be within 1..=100"),
        });
    }
    Ok(())
}

/// Detects cycles both in explicit `depends_on` references and in artifact-type transitions.
fn detect_graph_cycles(nodes: &[ActionNode]) -> Result<(), PlanError> {
    // Pass 1: Explicit depends_on graph cycle detection via 3-color DFS.
    let by_id: BTreeMap<&str, &ActionNode> =
        nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
    let mut color: BTreeMap<&str, u8> = BTreeMap::new(); // 0=white, 1=gray, 2=black
    let mut stack: Vec<&str> = Vec::new();

    for node in nodes {
        if *color.get(node.node_id.as_str()).unwrap_or(&0) == 0 {
            dfs_dep_cycle(node.node_id.as_str(), &by_id, &mut color, &mut stack)?;
        }
    }

    // Pass 2: Artifact-type transformation graph cycle detection (consumes -> produces).
    let mut edges: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for node in nodes {
        edges
            .entry(node.consumes_artifact.as_str())
            .or_default()
            .push((node.produces_artifact.as_str(), node.node_id.as_str()));
    }
    let mut art_color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut node_stack: Vec<(&str, &str)> = Vec::new(); // (artifact, entering_node_id)

    for &art in edges.keys() {
        if *art_color.get(art).unwrap_or(&0) == 0 {
            dfs_artifact_cycle(art, &edges, &mut art_color, &mut node_stack)?;
        }
    }
    Ok(())
}

fn dfs_dep_cycle<'a>(
    cur: &'a str,
    by_id: &BTreeMap<&'a str, &'a ActionNode>,
    color: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
) -> Result<(), PlanError> {
    color.insert(cur, 1);
    stack.push(cur);
    if let Some(node) = by_id.get(cur) {
        for dep in &node.depends_on {
            let dep_str = dep.as_str();
            match *color.get(dep_str).unwrap_or(&0) {
                1 => {
                    let pos = stack.iter().position(|&x| x == dep_str).unwrap_or(0);
                    let mut cycle: Vec<String> =
                        stack[pos..].iter().map(|&s| String::from(s)).collect();
                    cycle.push(String::from(dep_str));
                    return Err(PlanError::CycleDetected { cycle_nodes: cycle });
                }
                0 if by_id.contains_key(dep_str) => {
                    dfs_dep_cycle(dep_str, by_id, color, stack)?;
                }
                _ => {}
            }
        }
    }
    stack.pop();
    color.insert(cur, 2);
    Ok(())
}

fn dfs_artifact_cycle<'a>(
    art: &'a str,
    edges: &BTreeMap<&'a str, Vec<(&'a str, &'a str)>>,
    color: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<(&'a str, &'a str)>,
) -> Result<(), PlanError> {
    color.insert(art, 1);
    if let Some(nexts) = edges.get(art) {
        for &(next_art, node_id) in nexts {
            if next_art == art {
                return Err(PlanError::CycleDetected {
                    cycle_nodes: vec![String::from(node_id), String::from(node_id)],
                });
            }
            match *color.get(next_art).unwrap_or(&0) {
                1 => {
                    let pos = stack.iter().position(|(a, _)| *a == next_art).unwrap_or(0);
                    let mut cycle: Vec<String> = stack[pos..]
                        .iter()
                        .map(|(_, nid)| String::from(*nid))
                        .collect();
                    cycle.push(String::from(node_id));
                    return Err(PlanError::CycleDetected { cycle_nodes: cycle });
                }
                0 => {
                    stack.push((art, node_id));
                    dfs_artifact_cycle(next_art, edges, color, stack)?;
                    stack.pop();
                }
                _ => {}
            }
        }
    }
    color.insert(art, 2);
    Ok(())
}

fn node_authorized(
    node: &ActionNode,
    form: &StructuredGoalForm,
    grant: &LivingActionGrant,
) -> bool {
    if node.execution_location == ExecutionLocation::RemoteModelEnrichment
        && !grant.remote_enrichment_authorized
    {
        return false;
    }
    for scope in &node.required_scopes {
        if is_coarse_tier_token(scope) || !grant.authorizes_extra_scope(scope) {
            return false;
        }
    }
    // Inputs require READ; branch writes require WRITE on output_branch_scope.
    let read_ok = form
        .input_paths
        .iter()
        .all(|p| grant.authorizes_object(p, node.required_actions & rustic_rbus::ActionMask::READ));
    if !read_ok {
        return false;
    }
    let write_bits = node
        .required_actions
        .intersection(rustic_rbus::ActionMask::WRITE | rustic_rbus::ActionMask::CREATE);
    if !write_bits.is_empty() && !grant.authorizes_object(&form.output_branch_scope, write_bits) {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn dfs_find_paths<'a>(
    current_artifact: &'a str,
    target_artifact: &'a str,
    eligible: &[&'a ActionNode],
    max_depth: usize,
    expansions: &mut usize,
    cur_path: &mut Vec<&'a ActionNode>,
    visited_artifacts: &mut BTreeSet<&'a str>,
    results: &mut Vec<Vec<&'a ActionNode>>,
) -> Result<(), PlanError> {
    if current_artifact == target_artifact && !cur_path.is_empty() {
        results.push(cur_path.clone());
        return Ok(());
    }
    if cur_path.len() >= max_depth {
        return Ok(());
    }
    for &node in eligible {
        if node.consumes_artifact != current_artifact {
            continue;
        }
        *expansions = expansions.saturating_add(1);
        if *expansions > MAX_SOLVER_EXPANSIONS {
            return Err(PlanError::SearchBoundExceeded {
                max_expansions: MAX_SOLVER_EXPANSIONS,
            });
        }
        if visited_artifacts.contains(node.produces_artifact.as_str()) {
            continue;
        }
        // Check explicit depends_on satisfied by preceding nodes in path.
        let deps_met = node
            .depends_on
            .iter()
            .all(|dep| cur_path.iter().any(|prev| prev.node_id == *dep));
        if !deps_met {
            continue;
        }

        visited_artifacts.insert(node.produces_artifact.as_str());
        cur_path.push(node);
        dfs_find_paths(
            node.produces_artifact.as_str(),
            target_artifact,
            eligible,
            max_depth,
            expansions,
            cur_path,
            visited_artifacts,
            results,
        )?;
        cur_path.pop();
        visited_artifacts.remove(node.produces_artifact.as_str());
    }
    Ok(())
}

fn check_path_constraints(
    path: &[&ActionNode],
    constraints: &GoalConstraints,
) -> Result<(), String> {
    let total_cost: u64 = path
        .iter()
        .fold(0u64, |acc, n| acc.saturating_add(n.estimated_cost_minor));
    if total_cost > constraints.max_cost_minor {
        return Err(format!(
            "estimated cost {total_cost} exceeds max_cost_minor {}",
            constraints.max_cost_minor
        ));
    }
    if let Some(max_bytes) = constraints.max_output_bytes {
        let terminal_bytes = path.last().map_or(0, |n| n.estimated_output_bytes);
        if terminal_bytes > max_bytes {
            return Err(format!(
                "measured/estimated encoded output {terminal_bytes} bytes exceeds limit {max_bytes} bytes"
            ));
        }
    }
    if let Some(min_q) = constraints.min_quality_pct {
        for node in path {
            if let Some(q) = node.achieved_quality_pct
                && q < min_q
            {
                return Err(format!(
                    "node '{}' quality {q}% is below minimum quality floor {min_q}%",
                    node.node_id
                ));
            }
        }
    }
    Ok(())
}

fn select_unambiguous_path<'a>(
    form: &StructuredGoalForm,
    valid_paths: &[Vec<&'a ActionNode>],
) -> Result<Vec<&'a ActionNode>, PlanError> {
    if valid_paths.len() == 1 {
        return Ok(valid_paths[0].clone());
    }

    if let Some(ref preferred) = form.preferred_route_id {
        let matches: Vec<&Vec<&ActionNode>> = valid_paths
            .iter()
            .filter(|path| path_route_id(path) == *preferred)
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
    }

    let mut choices: Vec<DisambiguationChoice> = valid_paths
        .iter()
        .map(|path| {
            let route_id = path_route_id(path);
            let handlers: Vec<String> = path.iter().map(|n| n.handler_id.clone()).collect();
            let labels: Vec<&str> = path.iter().map(|n| n.label.as_str()).collect();
            let cost = path
                .iter()
                .fold(0u64, |acc, n| acc.saturating_add(n.estimated_cost_minor));
            let effects: Vec<&str> = path.iter().map(|n| n.effect_kind.as_str()).collect();
            DisambiguationChoice {
                choice_id: route_id,
                summary: labels.join(" -> "),
                step_handler_ids: handlers,
                estimated_cost_minor: cost,
                effect_summary: effects.join(", "),
            }
        })
        .collect();
    choices.sort_by(|a, b| a.choice_id.cmp(&b.choice_id));

    Err(PlanError::AmbiguousGoal {
        reason: format!(
            "goal '{}' matched {} distinct valid plans; select an explicit preferred_route_id before planning",
            form.goal_id,
            choices.len()
        ),
        choices,
    })
}

fn path_route_id(path: &[&ActionNode]) -> String {
    if let Some(tag) = path.iter().rev().find_map(|n| n.route_tag.as_ref()) {
        return tag.clone();
    }
    path.iter()
        .map(|n| n.node_id.as_str())
        .collect::<Vec<_>>()
        .join("+")
}

fn build_unsatisfiable_error(
    form: &StructuredGoalForm,
    failures: &[String],
    rejected_external: usize,
    rejected_inference: usize,
    rejected_memory: usize,
    rejected_permission: usize,
) -> PlanError {
    let mut violated = failures.to_vec();
    if violated.is_empty() {
        if rejected_external > 0 && form.locality == LocalityPolicy::LocalOnly {
            violated.push(String::from(
                "local-only locality forbids external upload or remote network nodes",
            ));
        }
        if rejected_inference > 0 && !form.inference_enabled {
            violated.push(String::from(
                "inference_enabled=false excludes inference-dependent steps",
            ));
        }
        if rejected_memory > 0 {
            violated.push(format!(
                "candidate steps exceeded max_memory_bytes ({})",
                form.constraints.max_memory_bytes
            ));
        }
        if rejected_permission > 0 {
            violated.push(String::from(
                "one or more candidate steps lacked live authorization",
            ));
        }
        if violated.is_empty() {
            violated.push(format!(
                "no local path transforms '{}' into '{}'",
                form.input_artifact_type, form.target_artifact_type
            ));
        }
    }

    let mut tradeoffs = vec![
        TradeoffAlternative {
            option_id: String::from("split-batches"),
            title: String::from("Split inputs into multiple local batches"),
            explanation: String::from(
                "Keep local-only processing and quality floor intact by splitting outputs across multiple bounded local drafts.",
            ),
            requires_new_grant: false,
            leaves_device: false,
        },
        TradeoffAlternative {
            option_id: String::from("relax-size-or-quality"),
            title: String::from("Adjust output size ceiling or minimum quality floor"),
            explanation: String::from(
                "Raise max_output_bytes or explicitly lower min_quality_pct in the structured goal form, then re-plan.",
            ),
            requires_new_grant: false,
            leaves_device: false,
        },
    ];
    if rejected_external > 0 {
        tradeoffs.push(TradeoffAlternative {
            option_id: String::from("separate-external-workflow"),
            title: String::from("Explicitly authorize an external link workflow separately"),
            explanation: String::from(
                "RusticOS will NEVER silently upload files to an external link; create a separate remote-authorized goal with explicit disclosure approval if external hosting is desired.",
            ),
            requires_new_grant: true,
            leaves_device: true,
        });
    }

    PlanError::UnsatisfiableConstraints {
        summary: format!(
            "Cannot satisfy all constraints for '{}' locally without violating limits; waiting for explicit human trade-off selection (silent external upload refused).",
            form.title
        ),
        violated_constraints: violated,
        tradeoffs,
        silent_external_fallback_refused: true,
    }
}

fn build_execution_plan(
    form: &StructuredGoalForm,
    registry: &LivingObjectRegistry,
    chosen_path: &[&ActionNode],
) -> Result<ExecutionPlan, PlanError> {
    let mut steps = Vec::with_capacity(chosen_path.len());
    let mut handler_versions_map: BTreeMap<String, String> = BTreeMap::new();
    let mut total_cost = 0u64;
    let mut total_duration = 0u64;

    for (idx, node) in chosen_path.iter().enumerate() {
        let reg = registry.get_handler(&node.handler_id).ok_or_else(|| {
            PlanError::HandlerNotRegistered {
                handler_id: node.handler_id.clone(),
            }
        })?;
        handler_versions_map.insert(node.handler_id.clone(), reg.package_version.clone());
        total_cost = total_cost.saturating_add(node.estimated_cost_minor);
        total_duration = total_duration.saturating_add(node.estimated_duration_ms);

        let step_id = format!("step-{:02}-{}", idx + 1, node.node_id);
        let idempotency_key = format!(
            "{}:{}:{}@{}",
            clean_goal_text(&form.goal_id),
            step_id,
            node.handler_id,
            reg.package_version
        );
        let leaves_device = node.requires_network
            || node.execution_location == ExecutionLocation::RemoteModelEnrichment
            || node.effect_kind.is_external();
        let destination = if leaves_device {
            format!("remote:{}", node.handler_id)
        } else {
            format!("branch:{}", form.output_branch_scope)
        };
        let inputs = if idx == 0 {
            form.input_paths.clone()
        } else {
            vec![format!(
                "branch-artifact:{}:{}",
                chosen_path[idx - 1].node_id,
                node.consumes_artifact
            )]
        };
        let outputs = vec![format!(
            "{}/{}",
            form.output_branch_scope.trim_end_matches('/'),
            node.produces_artifact.replace('/', "_")
        )];

        steps.push(PlanStep {
            step_index: idx,
            step_id,
            node_id: node.node_id.clone(),
            handler_id: node.handler_id.clone(),
            package_id: reg.package_id.clone(),
            handler_version: reg.package_version.clone(),
            action_id: node.action_id.clone(),
            label: node.label.clone(),
            depends_on: node.depends_on.clone(),
            effect_class: node.effect_class,
            effect_kind: node.effect_kind,
            execution_location: node.execution_location,
            information_flow: InformationFlow {
                inputs,
                outputs,
                leaves_device,
                destination,
            },
            estimated_cost_minor: node.estimated_cost_minor,
            estimated_duration_ms: node.estimated_duration_ms,
            estimated_output_bytes: node.estimated_output_bytes,
            achieved_quality_pct: node.achieved_quality_pct,
            rollback_limit: node.rollback_limit.clone(),
            confirmation_required: node.confirmation_required || reg.confirmation_required,
            idempotency_key,
        });
    }

    let mut input_revisions = if form.input_revisions.is_empty() {
        form.input_paths
            .iter()
            .map(|p| (p.clone(), String::from("rev-0")))
            .collect()
    } else {
        form.input_revisions.clone()
    };
    input_revisions.sort();

    let handler_versions: Vec<(String, String)> = handler_versions_map.into_iter().collect();
    let plan_digest = compute_intent_plan_digest(
        &form.goal_id,
        &form.title,
        form.locality,
        form.inference_enabled,
        &steps,
        &input_revisions,
        &handler_versions,
    );
    let plan_digest_hex = hex_encode_digest(&plan_digest);
    let plan_id = format!("plan-{}", &plan_digest_hex[..12]);
    let draft_only_by_default = !steps
        .iter()
        .any(|s| s.effect_kind.requires_separate_send_approval());
    let rollback_summary = if draft_only_by_default {
        format!(
            "All {} step(s) stage strictly in {} with originals untouched; discard branch to roll back completely.",
            steps.len(),
            form.output_branch_scope
        )
    } else {
        String::from(
            "Local branch staging is fully reversible; any separately approved external send cannot be recalled after transmission.",
        )
    };

    Ok(ExecutionPlan {
        schema_version: String::from(INTENT_PLANNER_SCHEMA),
        plan_id,
        goal_id: clean_goal_text(&form.goal_id),
        goal_title: clean_goal_text(&form.title),
        inference_enabled: form.inference_enabled,
        locality: form.locality,
        catalog_generation: registry.catalog_generation(),
        steps,
        input_revisions,
        handler_versions,
        total_estimated_cost_minor: total_cost,
        total_estimated_duration_ms: total_duration,
        rollback_summary,
        draft_only_by_default,
        constraints: form.constraints.clone(),
        plan_digest,
        plan_digest_hex,
    })
}
