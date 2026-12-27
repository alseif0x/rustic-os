// SPDX-License-Identifier: Apache-2.0
//! Canonical 20-tool catalog definition and live-grant capability filtering.

use alloc::vec::Vec;
use rustic_rbus::{ActionMask, GrantRecord, ResourceScope};

use crate::schema;

/// Exact number of canonical tools shared by external MCP agents and the internal assistant.
pub const CANONICAL_TOOL_COUNT: usize = 20;

/// Maximum client wait window in seconds for `permission_wait`, `mission_wait`, and `run_wait`.
pub const MAX_WAIT_SECONDS: u64 = 45;

/// Logical tool group matching the RusticOS agent product surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToolGroup {
    Session,
    Mission,
    Files,
    Runs,
    Permissions,
}

impl ToolGroup {
    /// Returns the stable lowercase identifier for this tool group.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Mission => "mission",
            Self::Files => "files",
            Self::Runs => "runs",
            Self::Permissions => "permissions",
        }
    }
}

/// Single capability requirement satisfied by a live [`GrantRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityClause {
    /// Always available to any connected agent (session inspection and permission requests).
    Always,
    /// Requires a single live grant covering any workspace subtree (or global) with `actions`.
    Workspace(ActionMask),
    /// Requires a single live grant covering `ResourceScope::Service(service)` (or global).
    Service {
        service: &'static str,
        actions: ActionMask,
    },
}

/// Capability descriptor governing whether a canonical tool is exposed for a caller's live grants.
///
/// `any_of` is evaluated in disjunctive normal form: a tool is exposed when **at least one**
/// clause slice in `any_of` has **all** of its [`CapabilityClause`] entries satisfied by live
/// grants at `now_tick`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToolRequirement {
    /// Primary backing `RBus` service name (`agent`, `mission`, `vfs`, `run`, or `approval`).
    pub primary_service: &'static str,
    /// Primary backing `RBus` action name.
    pub primary_action: &'static str,
    /// Whether this tool operates on workspace paths.
    pub requires_workspace: bool,
    /// Disjunction of conjunctions of live-grant requirements.
    pub any_of: &'static [&'static [CapabilityClause]],
}

/// Static specification of one canonical agent tool.
#[derive(Clone, Copy, Debug)]
pub struct ToolSpec {
    pub name: &'static str,
    pub group: ToolGroup,
    pub description: &'static str,
    pub requirement: ToolRequirement,
    schema_fn: fn() -> rustic_rbus::JsonValue,
}

impl ToolSpec {
    /// Builds the JSON Schema `inputSchema` for this tool.
    pub fn input_schema(&self) -> rustic_rbus::JsonValue {
        (self.schema_fn)()
    }
}

const ALWAYS_CLAUSES: &[&[CapabilityClause]] = &[&[CapabilityClause::Always]];

const MISSION_OPEN_CLAUSES: &[&[CapabilityClause]] = &[&[
    CapabilityClause::Service {
        service: "mission",
        actions: ActionMask::SNAPSHOT,
    },
    CapabilityClause::Workspace(ActionMask::READ),
]];

const MISSION_READ_CLAUSES: &[&[CapabilityClause]] = &[&[CapabilityClause::Service {
    service: "mission",
    actions: ActionMask::READ,
}]];

const MISSION_MUTATE_CLAUSES: &[&[CapabilityClause]] = &[&[CapabilityClause::Service {
    service: "mission",
    actions: ActionMask::SNAPSHOT,
}]];

const FS_READ_CLAUSES: &[&[CapabilityClause]] = &[&[CapabilityClause::Workspace(ActionMask::READ)]];

const FS_WRITE_CLAUSES: &[&[CapabilityClause]] = &[
    &[CapabilityClause::Workspace(ActionMask::WRITE)],
    &[
        CapabilityClause::Service {
            service: "mission",
            actions: ActionMask::SNAPSHOT,
        },
        CapabilityClause::Workspace(ActionMask::SNAPSHOT),
    ],
];

const FS_EDIT_CLAUSES: &[&[CapabilityClause]] = &[
    &[CapabilityClause::Workspace(
        ActionMask::READ.union(ActionMask::WRITE),
    )],
    &[
        CapabilityClause::Service {
            service: "mission",
            actions: ActionMask::SNAPSHOT,
        },
        CapabilityClause::Workspace(ActionMask::READ.union(ActionMask::SNAPSHOT)),
    ],
];

const FS_MOVE_CLAUSES: &[&[CapabilityClause]] = &[
    &[CapabilityClause::Workspace(
        ActionMask::WRITE.union(ActionMask::DELETE),
    )],
    &[
        CapabilityClause::Service {
            service: "mission",
            actions: ActionMask::SNAPSHOT,
        },
        CapabilityClause::Workspace(ActionMask::READ.union(ActionMask::SNAPSHOT)),
    ],
];

const FS_DELETE_CLAUSES: &[&[CapabilityClause]] = &[
    &[CapabilityClause::Workspace(ActionMask::DELETE)],
    &[
        CapabilityClause::Service {
            service: "mission",
            actions: ActionMask::SNAPSHOT,
        },
        CapabilityClause::Workspace(ActionMask::READ.union(ActionMask::SNAPSHOT)),
    ],
];

const RUN_START_CLAUSES: &[&[CapabilityClause]] = &[&[
    CapabilityClause::Service {
        service: "run",
        actions: ActionMask::EXEC,
    },
    CapabilityClause::Workspace(ActionMask::READ),
]];

const RUN_WAIT_CLAUSES: &[&[CapabilityClause]] = &[&[CapabilityClause::Service {
    service: "run",
    actions: ActionMask::READ,
}]];

const RUN_CANCEL_CLAUSES: &[&[CapabilityClause]] = &[&[CapabilityClause::Service {
    service: "run",
    actions: ActionMask::WRITE,
}]];

/// The exact 20 canonical RusticOS agent tools.
pub const CANONICAL_TOOLS: [ToolSpec; CANONICAL_TOOL_COUNT] = [
    // Session (1)
    ToolSpec {
        name: "session_info",
        group: ToolGroup::Session,
        description: "Inspect the caller's active agent session, allowed scopes, expiry, and live capability grants.",
        requirement: ToolRequirement {
            primary_service: "agent",
            primary_action: "session_info",
            requires_workspace: false,
            any_of: ALWAYS_CLAUSES,
        },
        schema_fn: schema::session_info_schema,
    },
    // Mission (7)
    ToolSpec {
        name: "mission_open",
        group: ToolGroup::Mission,
        description: "Open an isolated persistent RusticFS CoW branch mission scoped to a workspace folder.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "open",
            requires_workspace: true,
            any_of: MISSION_OPEN_CLAUSES,
        },
        schema_fn: schema::mission_open_schema,
    },
    ToolSpec {
        name: "mission_status",
        group: ToolGroup::Mission,
        description: "Inspect mission state, branch path, change counts, conflicts, and review digest.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "status",
            requires_workspace: true,
            any_of: MISSION_READ_CLAUSES,
        },
        schema_fn: schema::mission_target_schema,
    },
    ToolSpec {
        name: "mission_diff",
        group: ToolGroup::Mission,
        description: "Compute the branch diff, live conflict list, SHA-256 review digest, and side-by-side preview for a mission.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "diff",
            requires_workspace: true,
            any_of: MISSION_READ_CLAUSES,
        },
        schema_fn: schema::mission_target_schema,
    },
    ToolSpec {
        name: "mission_submit",
        group: ToolGroup::Mission,
        description: "Freeze a mission branch and submit its deterministic SHA-256 review digest for human approval.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "submit",
            requires_workspace: true,
            any_of: MISSION_MUTATE_CLAUSES,
        },
        schema_fn: schema::mission_submit_schema,
    },
    ToolSpec {
        name: "mission_wait",
        group: ToolGroup::Mission,
        description: "Wait up to 45 seconds for a human review decision (merged, request_changes, discarded, or suspended) on a submitted mission.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "wait",
            requires_workspace: true,
            any_of: MISSION_READ_CLAUSES,
        },
        schema_fn: schema::mission_wait_schema,
    },
    ToolSpec {
        name: "mission_refresh",
        group: ToolGroup::Mission,
        description: "Rebase an open or submitted mission branch onto the latest live RusticFS tree.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "refresh",
            requires_workspace: true,
            any_of: MISSION_MUTATE_CLAUSES,
        },
        schema_fn: schema::mission_target_schema,
    },
    ToolSpec {
        name: "mission_abandon",
        group: ToolGroup::Mission,
        description: "Discard an active or suspended mission branch without modifying live workspace files.",
        requirement: ToolRequirement {
            primary_service: "mission",
            primary_action: "abandon",
            requires_workspace: true,
            any_of: MISSION_MUTATE_CLAUSES,
        },
        schema_fn: schema::mission_target_schema,
    },
    // Files (7)
    ToolSpec {
        name: "fs_list",
        group: ToolGroup::Files,
        description: "List directory entries inside an authorized workspace path or mission branch.",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "list",
            requires_workspace: true,
            any_of: FS_READ_CLAUSES,
        },
        schema_fn: schema::fs_list_schema,
    },
    ToolSpec {
        name: "fs_read",
        group: ToolGroup::Files,
        description: "Read UTF-8 file contents and optimistic Stat.generation version inside an authorized scope or mission branch.",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "read",
            requires_workspace: true,
            any_of: FS_READ_CLAUSES,
        },
        schema_fn: schema::fs_read_schema,
    },
    ToolSpec {
        name: "fs_search",
        group: ToolGroup::Files,
        description: "Perform a bounded deterministic substring search within an authorized directory or mission branch.",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "list",
            requires_workspace: true,
            any_of: FS_READ_CLAUSES,
        },
        schema_fn: schema::fs_search_schema,
    },
    ToolSpec {
        name: "fs_write",
        group: ToolGroup::Files,
        description: "Write UTF-8 file contents with optional optimistic expected_version, idempotency_key, and mission_id.",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "write",
            requires_workspace: true,
            any_of: FS_WRITE_CLAUSES,
        },
        schema_fn: schema::fs_write_schema,
    },
    ToolSpec {
        name: "fs_edit",
        group: ToolGroup::Files,
        description: "Replace a single exact substring in a file using optimistic Stat.generation concurrency (rejecting missing or ambiguous matches).",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "write",
            requires_workspace: true,
            any_of: FS_EDIT_CLAUSES,
        },
        schema_fn: schema::fs_edit_schema,
    },
    ToolSpec {
        name: "fs_move",
        group: ToolGroup::Files,
        description: "Rename or move a file or directory within an authorized workspace scope or mission branch.",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "rename",
            requires_workspace: true,
            any_of: FS_MOVE_CLAUSES,
        },
        schema_fn: schema::fs_move_schema,
    },
    ToolSpec {
        name: "fs_delete",
        group: ToolGroup::Files,
        description: "Delete a regular file (or empty directory when dir=true) inside an authorized workspace scope or mission branch.",
        requirement: ToolRequirement {
            primary_service: "vfs",
            primary_action: "unlink",
            requires_workspace: true,
            any_of: FS_DELETE_CLAUSES,
        },
        schema_fn: schema::fs_delete_schema,
    },
    // Runs (3)
    ToolSpec {
        name: "run_start",
        group: ToolGroup::Runs,
        description: "Start an isolated js, wasm, or confirmation-gated elf execution inside an open mission branch.",
        requirement: ToolRequirement {
            primary_service: "run",
            primary_action: "start",
            requires_workspace: true,
            any_of: RUN_START_CLAUSES,
        },
        schema_fn: schema::run_start_schema,
    },
    ToolSpec {
        name: "run_wait",
        group: ToolGroup::Runs,
        description: "Wait up to 45 seconds for an isolated run to finish and return its exit status and captured output slice.",
        requirement: ToolRequirement {
            primary_service: "run",
            primary_action: "wait",
            requires_workspace: false,
            any_of: RUN_WAIT_CLAUSES,
        },
        schema_fn: schema::run_wait_schema,
    },
    ToolSpec {
        name: "run_cancel",
        group: ToolGroup::Runs,
        description: "Cancel a queued or running isolated mission execution.",
        requirement: ToolRequirement {
            primary_service: "run",
            primary_action: "cancel",
            requires_workspace: false,
            any_of: RUN_CANCEL_CLAUSES,
        },
        schema_fn: schema::run_cancel_schema,
    },
    // Permissions (2)
    ToolSpec {
        name: "permission_request",
        group: ToolGroup::Permissions,
        description: "Submit an explicit human-approval permission request (workspace, service, egress, or action) and return its pollable ticket ID.",
        requirement: ToolRequirement {
            primary_service: "approval",
            primary_action: "request",
            requires_workspace: false,
            any_of: ALWAYS_CLAUSES,
        },
        schema_fn: schema::permission_request_schema,
    },
    ToolSpec {
        name: "permission_wait",
        group: ToolGroup::Permissions,
        description: "Wait up to 45 seconds for a human decision (once, for_mission, deny, or expired) on an approval ticket.",
        requirement: ToolRequirement {
            primary_service: "approval",
            primary_action: "wait",
            requires_workspace: false,
            any_of: ALWAYS_CLAUSES,
        },
        schema_fn: schema::permission_wait_schema,
    },
];

/// Looks up one canonical tool specification by its exact name.
pub fn find_tool(name: &str) -> Option<&'static ToolSpec> {
    CANONICAL_TOOLS.iter().find(|tool| tool.name == name)
}

/// Returns `true` when `name` is one of the 3 pollable wait tools (`permission_wait`,
/// `mission_wait`, `run_wait`).
pub fn is_wait_tool(name: &str) -> bool {
    matches!(name, "permission_wait" | "mission_wait" | "run_wait")
}

/// Returns `true` when `grant` is unrevoked and has not expired at `now_tick`.
pub fn is_grant_live(grant: &GrantRecord, now_tick: u64) -> bool {
    !grant.revoked && grant.expires_tick.is_none_or(|exp| now_tick < exp)
}

fn clause_satisfied(clause: CapabilityClause, grants: &[GrantRecord], now_tick: u64) -> bool {
    match clause {
        CapabilityClause::Always => true,
        CapabilityClause::Workspace(required) => grants.iter().any(|g| {
            is_grant_live(g, now_tick)
                && g.actions.contains(required)
                && matches!(g.scope, ResourceScope::Workspace(_) | ResourceScope::Global)
        }),
        CapabilityClause::Service { service, actions } => grants.iter().any(|g| {
            is_grant_live(g, now_tick)
                && g.actions.contains(actions)
                && match &g.scope {
                    ResourceScope::Service(name) => name == service,
                    ResourceScope::Global => true,
                    ResourceScope::Workspace(_) | ResourceScope::Process(_) => false,
                }
        }),
    }
}

/// Returns `true` when `grants` (evaluated at `now_tick`) permit exposing `tool`.
pub fn is_tool_permitted(tool: &ToolSpec, grants: &[GrantRecord], now_tick: u64) -> bool {
    tool.requirement.any_of.iter().any(|conjunction| {
        conjunction
            .iter()
            .all(|&clause| clause_satisfied(clause, grants, now_tick))
    })
}

/// Filters [`CANONICAL_TOOLS`] to only the tools permitted by the caller's live `grants` at
/// `now_tick`, preserving canonical ordering.
///
/// Connected agents always see `session_info`, `permission_request`, and `permission_wait`
/// so they can inspect their session and request additional permissions cleanly.
pub fn filter_tools_for_grants(grants: &[GrantRecord], now_tick: u64) -> Vec<&'static ToolSpec> {
    CANONICAL_TOOLS
        .iter()
        .filter(|tool| is_tool_permitted(tool, grants, now_tick))
        .collect()
}
