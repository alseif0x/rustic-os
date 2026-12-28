// SPDX-License-Identifier: Apache-2.0
//! First-party `agent` `RBus` service schema registration and payload encoders.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{AgentSession, PolicyRule, StagedStop, format_action_mask};
use rustic_rbus::{
    ActionDesc, ActionMask, ConfirmationPolicy, GrantRecord, ParamDesc, ParamType, ResourceScope,
    SchemaRegistry, ServiceDesc, Value,
};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the first-party `agent` service (`service:agent`) in `registry`.
pub(crate) fn register_agent_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("agent"),
        version: String::from("0.1.0"),
        description: String::from(
            "Agent session identity, mandatory finite TTLs, fail-closed /etc/agents/policy, and staged stop control",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("session_open"),
                description: String::from(
                    "Open an authenticated agent session with mandatory finite TTL and /etc/agents/policy concrete grants",
                ),
                required_action: ActionMask::CREATE,
                params: vec![
                    p(
                        "name",
                        ParamType::Str,
                        true,
                        "Agent name matched against /etc/agents/policy",
                    ),
                    p(
                        "kind",
                        ParamType::Str,
                        false,
                        "Agent kind: external_mcp, internal_assistant, or custom",
                    ),
                    p(
                        "subject_pid",
                        ParamType::U64,
                        false,
                        "Bound Ring-3 PID (defaults to caller; admin-only for other PIDs)",
                    ),
                    p(
                        "ttl_ms",
                        ParamType::U64,
                        false,
                        "Finite session TTL in ms (1..=28800000, converted to 100 Hz ticks, capped by policy max_ttl_ms)",
                    ),
                    p(
                        "expires_tick",
                        ParamType::U64,
                        false,
                        "Explicit finite expiry tick (alternative to ttl_ms)",
                    ),
                    p(
                        "client_name",
                        ParamType::Str,
                        false,
                        "Optional paired client display name",
                    ),
                    p(
                        "pairing_code",
                        ParamType::Str,
                        false,
                        "Optional pairing code identifier",
                    ),
                    p(
                        "scopes",
                        ParamType::Str,
                        false,
                        "Optional subset of policy-permitted scopes (list or comma-separated)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("session_info"),
                description: String::from(
                    "Inspect own active agent session (admin may pass session_id to inspect any session)",
                ),
                required_action: ActionMask::READ,
                params: vec![p(
                    "session_id",
                    ParamType::U64,
                    false,
                    "Session ID to inspect (admin for other sessions)",
                )],
            },
            ActionDesc {
                name: String::from("session_list"),
                description: String::from(
                    "List agent sessions (admin sees all; non-admin sees only own active session)",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("session_stop"),
                description: String::from(
                    "Initiate staged stop: immediately revoke grants/approvals, suspend missions, and wait for active runs",
                ),
                required_action: ActionMask::WRITE,
                params: vec![
                    p(
                        "session_id",
                        ParamType::U64,
                        false,
                        "Session ID to stop (defaults to caller's active session)",
                    ),
                    p(
                        "pending_run_ids",
                        ParamType::Str,
                        false,
                        "Admin only: active run IDs awaiting stop confirmation (list or CSV)",
                    ),
                    p(
                        "reason",
                        ParamType::Str,
                        false,
                        "Optional stop reason attached to suspended missions",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("session_confirm_run_stopped"),
                description: String::from(
                    "Admin: confirm termination of a pending run so a stopping session can reach stopped",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("session_id", ParamType::U64, true, "Stopping session ID"),
                    p("run_id", ParamType::U64, true, "Confirmed stopped run ID"),
                ],
            },
            ActionDesc {
                name: String::from("policy_show"),
                description: String::from(
                    "Admin: inspect /etc/agents/policy status, parsed concrete rules, and pretty-formatted text",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("policy_reload"),
                description: String::from(
                    "Admin: reload and validate /etc/agents/policy (fail-closed on any syntax or tier error)",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("grants"),
                description: String::from(
                    "Inspect the caller's own live capability grants, broker tick, and compositor availability",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("pair_request"),
                description: String::from(
                    "Request hardware-confirmed external agent pairing via the compositor Trusted System Prompt",
                ),
                required_action: ActionMask::CREATE,
                params: vec![
                    p(
                        "scope",
                        ParamType::Str,
                        true,
                        "Requested workspace folder scope",
                    ),
                    p(
                        "client_name",
                        ParamType::Str,
                        false,
                        "External client identity shown in the Trusted System Prompt",
                    ),
                    p(
                        "pairing_code",
                        ParamType::Str,
                        false,
                        "Optional 6-char pairing verification code",
                    ),
                    p(
                        "ttl_ms",
                        ParamType::U64,
                        false,
                        "Optional finite session lifetime in ms (capped at 8h)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("pair_poll"),
                description: String::from(
                    "Non-blocking poll of the caller's active external agent pairing Trusted System Prompt",
                ),
                required_action: ActionMask::READ,
                params: vec![p(
                    "prompt_id",
                    ParamType::U64,
                    false,
                    "Pending Trusted System Prompt ID",
                )],
            },
            ActionDesc {
                name: String::from("pair_cancel"),
                description: String::from(
                    "Cancel and dismiss the caller's active external agent pairing Trusted System Prompt",
                ),
                required_action: ActionMask::WRITE,
                params: vec![p(
                    "prompt_id",
                    ParamType::U64,
                    false,
                    "Pending Trusted System Prompt ID",
                )],
            },
            crate::trust_center_ops::agent_stop_all_action_desc(),
        ],
    });
}

/// Encodes a [`StagedStop`] record into a structured `RBus` map.
pub(crate) fn encode_staged_stop(stop: &StagedStop) -> Value {
    let pending: Vec<Value> = stop
        .pending_run_ids
        .iter()
        .map(|&id| Value::U64(id))
        .collect();
    Value::Map(vec![
        (
            String::from("requested_tick"),
            Value::U64(stop.requested_tick),
        ),
        (
            String::from("stage"),
            Value::Str(String::from(stop.stage.as_str())),
        ),
        (
            String::from("access_revoked"),
            Value::Bool(stop.access_revoked),
        ),
        (
            String::from("missions_suspended"),
            Value::Bool(stop.missions_suspended),
        ),
        (String::from("pending_run_ids"), Value::List(pending)),
        (
            String::from("confirmed_tick"),
            stop.confirmed_tick.map_or(Value::Null, Value::U64),
        ),
    ])
}

/// Encodes an [`AgentSession`] into a structured `RBus` map.
pub(crate) fn encode_session(session: &AgentSession, active_grants: u64) -> Value {
    let scopes: Vec<Value> = session
        .allowed_scopes
        .iter()
        .map(|s| Value::Str(s.clone()))
        .collect();
    let runs: Vec<Value> = session
        .active_run_ids
        .iter()
        .map(|&id| Value::U64(id))
        .collect();
    let pairing = match &session.pairing {
        Some(info) => Value::Map(vec![
            (
                String::from("client_name"),
                Value::Str(info.client_name.clone()),
            ),
            (String::from("code"), Value::Str(info.code.clone())),
            (String::from("paired_tick"), Value::U64(info.paired_tick)),
        ]),
        None => Value::Null,
    };
    let stop = session
        .stop
        .as_ref()
        .map_or(Value::Null, encode_staged_stop);

    Value::Map(vec![
        (String::from("session_id"), Value::U64(session.id)),
        (
            String::from("kind"),
            Value::Str(String::from(session.kind.as_str())),
        ),
        (String::from("name"), Value::Str(session.name.clone())),
        (String::from("subject_pid"), Value::U64(session.subject.pid)),
        (
            String::from("boot_gen"),
            Value::U64(session.subject.boot_gen),
        ),
        (
            String::from("state"),
            Value::Str(String::from(session.state.as_str())),
        ),
        (
            String::from("created_tick"),
            Value::U64(session.created_tick),
        ),
        (
            String::from("expires_tick"),
            Value::U64(session.expires_tick),
        ),
        (String::from("allowed_scopes"), Value::List(scopes)),
        (
            String::from("active_mission_id"),
            session.active_mission_id.map_or(Value::Null, Value::U64),
        ),
        (String::from("active_run_ids"), Value::List(runs)),
        (String::from("active_grants"), Value::U64(active_grants)),
        (String::from("pairing"), pairing),
        (String::from("stop"), stop),
    ])
}

/// Encodes a single concrete [`PolicyRule`] for `agent.policy_show`.
pub(crate) fn encode_policy_rule(rule: &PolicyRule) -> Value {
    let conf = match rule.confirmation {
        ConfirmationPolicy::None => "none",
        ConfirmationPolicy::Required => "required",
    };
    Value::Map(vec![
        (String::from("label"), Value::Str(rule.label.clone())),
        (
            String::from("agent"),
            Value::Str(rule.agent_name.clone().unwrap_or_else(|| String::from("*"))),
        ),
        (
            String::from("kind"),
            Value::Str(String::from(rule.kind.map_or("*", |k| k.as_str()))),
        ),
        (String::from("scope"), Value::Str(rule.scope.as_display())),
        (
            String::from("actions"),
            Value::Str(format_action_mask(rule.actions)),
        ),
        (String::from("confirmation"), Value::Str(String::from(conf))),
        (String::from("max_ttl_ms"), Value::U64(rule.max_ttl_ms)),
    ])
}

/// Encodes a single live [`GrantRecord`] into a structured `RBus` map for self-grant introspection.
pub(crate) fn encode_grant_record(g: &GrantRecord) -> Value {
    let scope = match &g.scope {
        ResourceScope::Workspace(p) => p.clone(),
        ResourceScope::Service(s) => alloc::format!("service:{s}"),
        ResourceScope::Process(p) => alloc::format!("pid:{p}"),
        ResourceScope::Global => String::from("*"),
    };
    let autonomy = match g.autonomy {
        rustic_rbus::AutonomyMode::Manual => "manual",
        rustic_rbus::AutonomyMode::Delegated => "delegated",
    };
    let confirmation = match g.confirmation {
        ConfirmationPolicy::None => "none",
        ConfirmationPolicy::Required => "required",
    };
    Value::Map(vec![
        (String::from("id"), Value::U64(g.id.raw())),
        (String::from("pid"), Value::U64(g.subject.pid)),
        (String::from("boot_gen"), Value::U64(g.subject.boot_gen)),
        (String::from("scope"), Value::Str(scope)),
        (
            String::from("actions"),
            Value::U64(u64::from(g.actions.bits())),
        ),
        (String::from("autonomy"), Value::Str(String::from(autonomy))),
        (
            String::from("confirmation"),
            Value::Str(String::from(confirmation)),
        ),
        (String::from("issued_tick"), Value::U64(g.issued_tick)),
        (
            String::from("expires_tick"),
            g.expires_tick.map_or(Value::Null, Value::U64),
        ),
        (String::from("generation"), Value::U64(g.generation)),
        (String::from("revoked"), Value::Bool(g.revoked)),
        (
            String::from("revoked_tick"),
            g.revoked_tick.map_or(Value::Null, Value::U64),
        ),
        (
            String::from("snapshot_name"),
            g.snapshot_name
                .as_ref()
                .map_or(Value::Null, |s| Value::Str(s.clone())),
        ),
    ])
}
