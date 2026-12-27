// SPDX-License-Identifier: Apache-2.0
//! First-party `mission` `RBus` schema registration and response payload encoders.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, ParamDesc, ParamType, SchemaRegistry, ServiceDesc, Value,
};
use rustic_sdk::vfs::BranchState;

use crate::mission::{MissionRecord, ReconcileReport, ReconcileStatus};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

fn mission_target_params() -> Vec<ParamDesc> {
    vec![
        p("mission_id", ParamType::U64, false, "Persistent mission ID"),
        p(
            "name",
            ParamType::Str,
            false,
            "Mission name (alternative to mission_id)",
        ),
    ]
}

/// Registers the unified persistent `mission` service schema in `registry`.
pub(crate) fn register_mission_schema(registry: &mut SchemaRegistry) {
    let open_params = vec![
        p("name", ParamType::Str, false, "Human-readable mission name"),
        p("title", ParamType::Str, false, "Alias for mission name"),
        p(
            "subject_pid",
            ParamType::U64,
            false,
            "Bound Ring-3 subject PID (defaults to caller)",
        ),
        p(
            "scope",
            ParamType::Str,
            false,
            "Workspace scope prefix (default /work)",
        ),
        p(
            "max_steps",
            ParamType::U64,
            false,
            "Maximum staged mutation steps (1..=64, default 16)",
        ),
        p(
            "ttl_ticks",
            ParamType::U64,
            false,
            "Optional mission TTL in monotonic ticks",
        ),
        p(
            "egress_policy",
            ParamType::Str,
            false,
            "Per-subject egress rule: deny, inherit, or allow_host",
        ),
        p(
            "egress_host",
            ParamType::Str,
            false,
            "Allowed destination host when egress_policy=allow_host",
        ),
        p(
            "egress_port",
            ParamType::U64,
            false,
            "Allowed destination port (0 = any)",
        ),
        p(
            "grant_write",
            ParamType::Bool,
            false,
            "Admin only: include ActionMask::WRITE in workspace grant",
        ),
        p(
            "comment",
            ParamType::Str,
            false,
            "Optional initial mission note",
        ),
    ];
    registry.register(ServiceDesc {
        name: String::from("mission"),
        version: String::from("0.2.0"),
        description: String::from(
            "Persistent RusticFS CoW branch missions with atomic /var/agents/missions metadata, SHA-256 review digests, 3-way merge, refresh, undo, and reconciliation",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("open"),
                description: String::from(
                    "Open a persistent CoW mission backed by a RusticFS folder branch and /var/agents/missions/<id>.meta",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: open_params.clone(),
            },
            ActionDesc {
                name: String::from("create"),
                description: String::from("Alias for mission.open"),
                required_action: ActionMask::SNAPSHOT,
                params: open_params,
            },
            ActionDesc {
                name: String::from("status"),
                description: String::from(
                    "Inspect persistent metadata, RusticFS branch usage, and reconciliation status",
                ),
                required_action: ActionMask::READ,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List persistent missions with branch usage, conflict counts, and orphan branches",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("step"),
                description: String::from(
                    "Execute a bounded write/delete/read step inside a mission's RusticFS branch",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Target mission ID"),
                    p(
                        "name",
                        ParamType::Str,
                        false,
                        "Mission name (alternative to mission_id)",
                    ),
                    p(
                        "op",
                        ParamType::Str,
                        true,
                        "Step operation: write, delete, or read",
                    ),
                    p(
                        "path",
                        ParamType::Str,
                        true,
                        "Absolute workspace path within mission scope",
                    ),
                    p("content", ParamType::Str, false, "UTF-8 payload for op=write"),
                ],
            },
            ActionDesc {
                name: String::from("diff"),
                description: String::from(
                    "Compute branch changes, live conflicts, SHA-256 digest, and side-by-side visual diff",
                ),
                required_action: ActionMask::READ,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("submit"),
                description: String::from(
                    "Seal the RusticFS branch and compute its deterministic SHA-256 review digest",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Mission ID"),
                    p("name", ParamType::Str, false, "Mission name"),
                    p("comment", ParamType::Str, false, "Optional review comment"),
                ],
            },
            ActionDesc {
                name: String::from("request_changes"),
                description: String::from(
                    "Admin: unseal a submitted mission back to open with review feedback",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Mission ID"),
                    p("name", ParamType::Str, false, "Mission name"),
                    p("comment", ParamType::Str, false, "Requested changes note"),
                ],
            },
            ActionDesc {
                name: String::from("merge"),
                description: String::from(
                    "Admin: atomically 3-way merge a submitted mission branch matching its mandatory review digest (refusing open missions and conflicts)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Mission ID to merge"),
                    p("name", ParamType::Str, false, "Mission name"),
                    p(
                        "expected_review_digest",
                        ParamType::Str,
                        true,
                        "Mandatory SHA-256 review digest matching the submitted mission (alias: expected_digest)",
                    ),
                    p(
                        "expected_digest",
                        ParamType::Str,
                        false,
                        "Alias for mandatory SHA-256 review digest matching the submitted mission",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("refresh"),
                description: String::from(
                    "Rebase an open or submitted mission branch onto the current live tree",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("undo"),
                description: String::from(
                    "Admin: atomically revert a merged mission via scoped RusticFS branch_undo",
                ),
                required_action: ActionMask::ADMIN,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("rollback"),
                description: String::from(
                    "Admin: 1-click rollback (discard active/suspended mission or branch_undo merged mission)",
                ),
                required_action: ActionMask::ADMIN,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("discard"),
                description: String::from(
                    "Drop an active or suspended mission branch without touching the live tree",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("abandon"),
                description: String::from("Alias for mission.discard"),
                required_action: ActionMask::SNAPSHOT,
                params: mission_target_params(),
            },
            ActionDesc {
                name: String::from("suspend"),
                description: String::from(
                    "Suspend an active mission and revoke its ephemeral grants",
                ),
                required_action: ActionMask::SNAPSHOT,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Mission ID"),
                    p("name", ParamType::Str, false, "Mission name"),
                    p(
                        "comment",
                        ParamType::Str,
                        false,
                        "Optional suspension reason",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("resume"),
                description: String::from(
                    "Admin: resume a suspended mission back to open (re-binding PID if requested)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("mission_id", ParamType::U64, false, "Mission ID"),
                    p("name", ParamType::Str, false, "Mission name"),
                    p(
                        "subject_pid",
                        ParamType::U64,
                        false,
                        "Optional new owner PID after reboot",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("reconcile"),
                description: String::from(
                    "Admin: reconcile /var/agents/missions/*.meta against live RusticFS branches",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("wait"),
                description: String::from(
                    "Return an immediate non-blocking review wait snapshot for a mission (pollable within 45s timeout)",
                ),
                required_action: ActionMask::READ,
                params: mission_target_params(),
            },
        ],
    });
}

/// Encodes summary fields for `mission.status` and `mission.list` entries.
pub(crate) fn mission_summary_fields(
    m: &MissionRecord,
    changes: u64,
    conflicts: u64,
    active_grants: u64,
) -> Vec<(String, Value)> {
    vec![
        (String::from("mission_id"), Value::U64(m.id)),
        (String::from("branch_id"), Value::U64(m.branch_id)),
        (String::from("name"), Value::Str(m.name.clone())),
        (String::from("title"), Value::Str(m.name.clone())),
        (String::from("branch"), Value::Str(m.branch_root())),
        (String::from("branch_path"), Value::Str(m.branch_root())),
        (
            String::from("display_branch"),
            Value::Str(m.display_branch()),
        ),
        (String::from("subject_pid"), Value::U64(m.owner_pid)),
        (
            String::from("session_id"),
            m.session_id.map_or(Value::Null, Value::U64),
        ),
        (String::from("scope"), Value::Str(m.scope.clone())),
        (
            String::from("state"),
            Value::Str(String::from(m.state.as_str())),
        ),
        (
            String::from("undo_available"),
            Value::Bool(m.state.undo_available()),
        ),
        (String::from("steps_used"), Value::U64(m.steps_used)),
        (String::from("max_steps"), Value::U64(m.max_steps)),
        (String::from("changes"), Value::U64(changes)),
        (String::from("conflicts"), Value::U64(conflicts)),
        (
            String::from("review_digest"),
            Value::Str(m.review_digest.clone().unwrap_or_default()),
        ),
        (String::from("comment"), Value::Str(m.comment.clone())),
        (
            String::from("reconcile_status"),
            Value::Str(String::from(m.reconcile_status.as_str())),
        ),
        (
            String::from("reconcile_note"),
            Value::Str(m.reconcile_note.clone()),
        ),
        (
            String::from("reconcile_ok"),
            Value::Bool(m.reconcile_status == ReconcileStatus::Ok),
        ),
        (
            String::from("egress_policy"),
            Value::Str(String::from(m.egress_policy.as_str())),
        ),
        (
            String::from("egress_host"),
            Value::Str(String::from(m.egress_policy.host())),
        ),
        (
            String::from("egress_port"),
            Value::U64(u64::from(m.egress_policy.port())),
        ),
        (String::from("active_grants"), Value::U64(active_grants)),
        (String::from("created_tick"), Value::U64(m.created_tick)),
        (String::from("updated_tick"), Value::U64(m.updated_tick)),
    ]
}

/// Encodes orphan RusticFS branch records from a reconciliation report.
pub(crate) fn encode_orphans(report: &ReconcileReport) -> Vec<Value> {
    report
        .orphans
        .iter()
        .map(|o| {
            let state = match o.state {
                BranchState::Open => "open",
                BranchState::Sealed => "sealed",
                BranchState::Merged => "merged",
            };
            Value::Map(vec![
                (String::from("branch_id"), Value::U64(o.branch_id)),
                (String::from("scope"), Value::Str(o.scope.clone())),
                (String::from("state"), Value::Str(String::from(state))),
                (String::from("generation"), Value::U64(o.generation)),
                (String::from("started_tick"), Value::U64(o.started_tick)),
            ])
        })
        .collect()
}
