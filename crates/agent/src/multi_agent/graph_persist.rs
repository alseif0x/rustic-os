// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Reboot-Safe Persistence Codec for [`super::graph::TaskGraph`]
//! (`#249` WP3, `rustic-multi-agent-v1`, strictly `revived_grants == 0`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::ActionMask;

use super::graph::TaskGraph;
use super::graph_types::{
    AgentRole, GraphRebootReport, MULTI_AGENT_SCHEMA, TaskAuthority, TaskNode, TaskRevisions,
    TaskState,
};
use super::{MultiAgentError, decode_escaped, encode_escaped};

/// Persists a [`TaskGraph`] cleanly WITHOUT serializing any live grants (`ADR-0002`).
pub fn serialize_task_graph(graph: &TaskGraph) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "schema={MULTI_AGENT_SCHEMA}\nmission_id={}\nlive_rev={}",
        graph.mission_id, graph.live_workspace_revision
    );
    for (path, content) in &graph.live_workspace {
        let _ = writeln!(
            out,
            "live_file|{}|{}",
            encode_escaped(path),
            encode_escaped(content)
        );
    }
    for node in graph.nodes.values() {
        let parent_str = node
            .parent_id
            .map_or_else(|| String::from("none"), |p| format!("{p}"));
        let deps_str = node
            .dependencies
            .iter()
            .map(|d| format!("{d}"))
            .collect::<Vec<_>>()
            .join(",");
        let scopes_str = node.authority.scopes.join(",");
        let _ = writeln!(
            out,
            "task|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            node.task_id,
            parent_str,
            node.depth,
            node.role.as_str(),
            encode_escaped(&node.actor_id),
            encode_escaped(&node.title),
            deps_str,
            encode_escaped(&node.revisions.input_revision),
            encode_escaped(&node.revisions.base_revision),
            encode_escaped(node.revisions.tested_revision.as_deref().unwrap_or("")),
            encode_escaped(&scopes_str),
            node.authority.allowed_actions.bits(),
            node.created_tick,
            node.deadline_tick,
            node.retry_count,
            node.max_retries,
            node.state.as_str(),
        );
    }
    out
}

/// Restores a persisted [`TaskGraph`] after reboot: every non-terminal task becomes
/// [`TaskState::Suspended`] with `revived_grants == 0` requiring fresh reauthorization.
pub fn restore_graph_after_reboot(
    serialized: &str,
) -> Result<(TaskGraph, GraphRebootReport), MultiAgentError> {
    let mut lines = serialized.lines().filter(|l| !l.trim().is_empty());
    let first = lines.next().ok_or(MultiAgentError::ParseError)?;
    if first != format!("schema={MULTI_AGENT_SCHEMA}") {
        return Err(MultiAgentError::InvalidSchemaVersion);
    }
    let mission_line = lines.next().ok_or(MultiAgentError::ParseError)?;
    let mission_id: u64 = mission_line
        .strip_prefix("mission_id=")
        .ok_or(MultiAgentError::ParseError)?
        .parse()
        .map_err(|_| MultiAgentError::ParseError)?;
    let rev_line = lines.next().ok_or(MultiAgentError::ParseError)?;
    let live_rev: u64 = rev_line
        .strip_prefix("live_rev=")
        .ok_or(MultiAgentError::ParseError)?
        .parse()
        .map_err(|_| MultiAgentError::ParseError)?;

    let mut graph = TaskGraph::new(mission_id, BTreeMap::new());
    graph.live_workspace_revision = live_rev;
    let mut suspended_ids = Vec::new();

    for line in lines {
        if let Some(rest) = line.strip_prefix("live_file|") {
            let (p, c) = rest.split_once('|').ok_or(MultiAgentError::ParseError)?;
            graph
                .live_workspace
                .insert(decode_escaped(p)?, decode_escaped(c)?);
            continue;
        }
        if let Some(rest) = line.strip_prefix("task|") {
            let node = parse_task_node(rest, &mut suspended_ids)?;
            graph.nodes.insert(node.task_id, node);
            continue;
        }
        return Err(MultiAgentError::ParseError);
    }

    let report = GraphRebootReport {
        restored_task_count: graph.nodes.len(),
        requires_reauthorization: !suspended_ids.is_empty(),
        suspended_task_ids: suspended_ids,
        revived_grants: 0,
    };
    Ok((graph, report))
}

fn parse_task_node(rest: &str, suspended_ids: &mut Vec<u64>) -> Result<TaskNode, MultiAgentError> {
    let parts: Vec<&str> = rest.split('|').collect();
    if parts.len() != 17 {
        return Err(MultiAgentError::ParseError);
    }
    let task_id: u64 = parts[0].parse().map_err(|_| MultiAgentError::ParseError)?;
    let parent_id = if parts[1] == "none" {
        None
    } else {
        Some(parts[1].parse().map_err(|_| MultiAgentError::ParseError)?)
    };
    let depth: usize = parts[2].parse().map_err(|_| MultiAgentError::ParseError)?;
    let role = AgentRole::parse(parts[3]).ok_or(MultiAgentError::ParseError)?;
    let actor_id = decode_escaped(parts[4])?;
    let title = decode_escaped(parts[5])?;
    let dependencies = if parts[6].is_empty() {
        Vec::new()
    } else {
        let mut dv = Vec::new();
        for tok in parts[6].split(',') {
            dv.push(tok.parse().map_err(|_| MultiAgentError::ParseError)?);
        }
        dv
    };
    let input_revision = decode_escaped(parts[7])?;
    let base_revision = decode_escaped(parts[8])?;
    let tested_raw = decode_escaped(parts[9])?;
    let tested_revision = (!tested_raw.is_empty()).then_some(tested_raw);
    let scopes_raw = decode_escaped(parts[10])?;
    let scopes: Vec<String> = scopes_raw
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let bits: u32 = parts[11].parse().map_err(|_| MultiAgentError::ParseError)?;
    let allowed_actions = ActionMask::from_bits(bits).ok_or(MultiAgentError::ParseError)?;
    let created_tick: u64 = parts[12].parse().map_err(|_| MultiAgentError::ParseError)?;
    let deadline_tick: u64 = parts[13].parse().map_err(|_| MultiAgentError::ParseError)?;
    let retry_count: u32 = parts[14].parse().map_err(|_| MultiAgentError::ParseError)?;
    let max_retries: u32 = parts[15].parse().map_err(|_| MultiAgentError::ParseError)?;
    let parsed_state = TaskState::parse(parts[16]).ok_or(MultiAgentError::ParseError)?;

    let restored_state = if parsed_state.is_terminal() {
        parsed_state
    } else {
        suspended_ids.push(task_id);
        TaskState::Suspended
    };
    Ok(TaskNode {
        task_id,
        parent_id,
        depth,
        role,
        actor_id,
        title,
        dependencies,
        revisions: TaskRevisions {
            input_revision,
            base_revision,
            tested_revision,
            branch_content_digest: None,
        },
        authority: TaskAuthority {
            // ADR-0002: zero grants EVER revive across reboot.
            grant_ids: Vec::new(),
            scopes,
            allowed_actions,
            expires_tick: 0,
            live: false,
        },
        created_tick,
        deadline_tick,
        retry_count,
        max_retries,
        state: restored_state,
        branch: None,
        queued_job_ids: Vec::new(),
        provider_stream_ids: Vec::new(),
        review_verdict: None,
    })
}
