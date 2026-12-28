// SPDX-License-Identifier: Apache-2.0
//! Static `rai/v1` action descriptor catalog and deterministic revision hashing (`#363`).
//!
//! Maps all 20 canonical RusticOS tools (`CANONICAL_TOOLS`) plus 6 honest `Unsupported`
//! descriptors for representative OS operations intentionally not exposed over MCP v1.

use alloc::format;
use alloc::string::String;

use rustic_rbus::serialize_json;

use crate::catalog::{ToolGroup, find_tool};

const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Side-effect classification advertised for every action descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectClass {
    ReadOnly,
    StagedWrite,
    DirectWrite,
    ExecSandboxed,
    ApprovalGate,
    SessionControl,
}

impl EffectClass {
    /// Returns the stable wire identifier for this effect class.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::StagedWrite => "staged_write",
            Self::DirectWrite => "direct_write",
            Self::ExecSandboxed => "exec_sandboxed",
            Self::ApprovalGate => "approval_gate",
            Self::SessionControl => "session_control",
        }
    }

    /// Parses a wire effect-class string (case-insensitive, trimmed).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_only" => Some(Self::ReadOnly),
            "staged_write" => Some(Self::StagedWrite),
            "direct_write" => Some(Self::DirectWrite),
            "exec_sandboxed" => Some(Self::ExecSandboxed),
            "approval_gate" => Some(Self::ApprovalGate),
            "session_control" => Some(Self::SessionControl),
            _ => None,
        }
    }
}

/// Execution boundary owning the backing handler for an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionDomain {
    Broker,
    VfsCow,
    WasmSandbox,
    HostBridge,
    Unsupported,
}

impl ExecutionDomain {
    /// Returns the stable wire identifier for this execution domain.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Broker => "broker",
            Self::VfsCow => "vfs_cow",
            Self::WasmSandbox => "wasm_sandbox",
            Self::HostBridge => "host_bridge",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Live availability status computed for an action descriptor against the caller's grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ActionAvailability {
    Available,
    RequiresApproval,
    Unsupported,
}

impl ActionAvailability {
    /// Returns the stable wire identifier for this availability status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::RequiresApproval => "requires_approval",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Static action descriptor mapping canonical tools and explicit unsupported OS operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaiActionDescriptor {
    pub action_id: &'static str,
    pub tool_name: Option<&'static str>,
    pub group: Option<ToolGroup>,
    pub summary: &'static str,
    pub effect_class: EffectClass,
    pub execution_domain: ExecutionDomain,
    pub keywords: &'static [&'static str],
    pub unsupported_reason: Option<&'static str>,
}

const fn real_action(
    action_id: &'static str,
    tool_name: &'static str,
    group: ToolGroup,
    summary: &'static str,
    effect_class: EffectClass,
    execution_domain: ExecutionDomain,
    keywords: &'static [&'static str],
) -> RaiActionDescriptor {
    RaiActionDescriptor {
        action_id,
        tool_name: Some(tool_name),
        group: Some(group),
        summary,
        effect_class,
        execution_domain,
        keywords,
        unsupported_reason: None,
    }
}

const fn unsupported_action(
    action_id: &'static str,
    summary: &'static str,
    effect_class: EffectClass,
    keywords: &'static [&'static str],
    reason: &'static str,
) -> RaiActionDescriptor {
    RaiActionDescriptor {
        action_id,
        tool_name: None,
        group: None,
        summary,
        effect_class,
        execution_domain: ExecutionDomain::Unsupported,
        keywords,
        unsupported_reason: Some(reason),
    }
}

/// Complete static RAI action catalog: all 20 canonical RusticOS tools plus 6 honest
/// `Unsupported` mappings for representative `#363` OS operations.
pub const RAI_ACTION_CATALOG: &[RaiActionDescriptor] = &[
    // Session (1)
    real_action(
        "session.info",
        "session_info",
        ToolGroup::Session,
        "Inspect active session state, allowed scopes, expiry, and live grants.",
        EffectClass::SessionControl,
        ExecutionDomain::Broker,
        &["session", "info", "grants", "scopes", "status", "expiry"],
    ),
    // Permissions (2)
    real_action(
        "permissions.request",
        "permission_request",
        ToolGroup::Permissions,
        "Request human-approved workspace, service, egress, or action permission.",
        EffectClass::ApprovalGate,
        ExecutionDomain::Broker,
        &[
            "permission",
            "permissions",
            "request",
            "approval",
            "grant",
            "scope",
        ],
    ),
    real_action(
        "permissions.wait",
        "permission_wait",
        ToolGroup::Permissions,
        "Wait up to 45s for a human approval ticket decision.",
        EffectClass::ApprovalGate,
        ExecutionDomain::Broker,
        &[
            "permission",
            "permissions",
            "wait",
            "approval",
            "ticket",
            "decision",
        ],
    ),
    // Files (7)
    real_action(
        "files.list",
        "fs_list",
        ToolGroup::Files,
        "List directory entries inside an authorized workspace or mission branch.",
        EffectClass::ReadOnly,
        ExecutionDomain::VfsCow,
        &[
            "list",
            "dir",
            "directory",
            "ls",
            "entries",
            "tree",
            "folder",
        ],
    ),
    real_action(
        "files.read",
        "fs_read",
        ToolGroup::Files,
        "Read UTF-8 file contents and optimistic version in scope or mission branch.",
        EffectClass::ReadOnly,
        ExecutionDomain::VfsCow,
        &[
            "read", "view", "inspect", "cat", "content", "source", "edit", "file",
        ],
    ),
    real_action(
        "files.search",
        "fs_search",
        ToolGroup::Files,
        "Bounded deterministic substring search inside an authorized workspace or branch.",
        EffectClass::ReadOnly,
        ExecutionDomain::VfsCow,
        &[
            "search",
            "find",
            "grep",
            "substring",
            "locate",
            "match",
            "query",
        ],
    ),
    real_action(
        "files.write",
        "fs_write",
        ToolGroup::Files,
        "Write UTF-8 file contents with optimistic version check and optional mission_id.",
        EffectClass::StagedWrite,
        ExecutionDomain::VfsCow,
        &["write", "create", "save", "overwrite", "append", "file"],
    ),
    real_action(
        "files.edit",
        "fs_edit",
        ToolGroup::Files,
        "Replace one exact unique substring in a file using optimistic concurrency.",
        EffectClass::StagedWrite,
        ExecutionDomain::VfsCow,
        &[
            "edit", "replace", "patch", "modify", "fix", "update", "code",
        ],
    ),
    real_action(
        "files.move",
        "fs_move",
        ToolGroup::Files,
        "Rename or move a file or directory within authorized scope or mission branch.",
        EffectClass::StagedWrite,
        ExecutionDomain::VfsCow,
        &["move", "rename", "mv", "relocate"],
    ),
    real_action(
        "files.delete",
        "fs_delete",
        ToolGroup::Files,
        "Delete a regular file or empty directory inside authorized scope or branch.",
        EffectClass::DirectWrite,
        ExecutionDomain::VfsCow,
        &["delete", "remove", "unlink", "rm", "rmdir"],
    ),
    // Mission (7)
    real_action(
        "mission.open",
        "mission_open",
        ToolGroup::Mission,
        "Open an isolated persistent RusticFS CoW branch mission for staged edits.",
        EffectClass::StagedWrite,
        ExecutionDomain::VfsCow,
        &[
            "mission", "open", "branch", "isolate", "stage", "edit", "cow",
        ],
    ),
    real_action(
        "mission.status",
        "mission_status",
        ToolGroup::Mission,
        "Inspect mission state, branch path, change counts, conflicts, and digest.",
        EffectClass::ReadOnly,
        ExecutionDomain::Broker,
        &["mission", "status", "state", "inspect", "conflicts"],
    ),
    real_action(
        "mission.diff",
        "mission_diff",
        ToolGroup::Mission,
        "Compute mission branch diff, conflict list, and SHA-256 review digest.",
        EffectClass::ReadOnly,
        ExecutionDomain::VfsCow,
        &["mission", "diff", "changes", "review", "preview", "edit"],
    ),
    real_action(
        "mission.submit",
        "mission_submit",
        ToolGroup::Mission,
        "Freeze mission branch and submit deterministic review digest for approval.",
        EffectClass::ApprovalGate,
        ExecutionDomain::Broker,
        &["mission", "submit", "approve", "merge", "review", "edit"],
    ),
    real_action(
        "mission.wait",
        "mission_wait",
        ToolGroup::Mission,
        "Wait up to 45s for a human review decision on a submitted mission.",
        EffectClass::ApprovalGate,
        ExecutionDomain::Broker,
        &["mission", "wait", "review", "decision", "approval"],
    ),
    real_action(
        "mission.refresh",
        "mission_refresh",
        ToolGroup::Mission,
        "Rebase an open or submitted mission branch onto the latest live tree.",
        EffectClass::StagedWrite,
        ExecutionDomain::VfsCow,
        &["mission", "refresh", "rebase", "conflict", "sync"],
    ),
    real_action(
        "mission.abandon",
        "mission_abandon",
        ToolGroup::Mission,
        "Discard an active or suspended mission branch without changing live files.",
        EffectClass::SessionControl,
        ExecutionDomain::VfsCow,
        &["mission", "abandon", "discard", "abort"],
    ),
    // Runs (3)
    real_action(
        "runs.start",
        "run_start",
        ToolGroup::Runs,
        "Start an isolated js, wasm, or confirmation-gated elf test/run in a mission.",
        EffectClass::ExecSandboxed,
        ExecutionDomain::WasmSandbox,
        &[
            "run", "start", "test", "exec", "execute", "wasm", "js", "verify",
        ],
    ),
    real_action(
        "runs.wait",
        "run_wait",
        ToolGroup::Runs,
        "Wait up to 45s for an isolated test/run to complete and return output.",
        EffectClass::ReadOnly,
        ExecutionDomain::WasmSandbox,
        &["run", "wait", "test", "output", "exit", "result"],
    ),
    real_action(
        "runs.cancel",
        "run_cancel",
        ToolGroup::Runs,
        "Cancel a queued or running isolated mission execution.",
        EffectClass::SessionControl,
        ExecutionDomain::WasmSandbox,
        &["run", "cancel", "stop", "kill", "abort"],
    ),
    // Honest Unsupported OS Operations (#363)
    unsupported_action(
        "pkg.install",
        "Install system or user packages (not exposed over MCP v1).",
        EffectClass::DirectWrite,
        &["pkg", "package", "install", "apt", "software"],
        "package installation is not exposed over MCP v1; requires privileged local admin service",
    ),
    unsupported_action(
        "service.start",
        "Start an OS supervisor service (not exposed over MCP v1).",
        EffectClass::ExecSandboxed,
        &["service", "daemon", "start", "supervisor", "systemd"],
        "service lifecycle control is not exposed over MCP v1; internal supervisor service only",
    ),
    unsupported_action(
        "sys.mem_inspect",
        "Inspect kernel or host process memory (not exposed over MCP v1).",
        EffectClass::ReadOnly,
        &[
            "sys", "system", "mem", "memory", "inspect", "kernel", "proc",
        ],
        "kernel and process memory inspection is not exposed to external MCP agents",
    ),
    unsupported_action(
        "app.open",
        "Launch a GUI desktop application (not exposed over MCP v1).",
        EffectClass::SessionControl,
        &["app", "application", "launch", "open", "gui", "desktop"],
        "GUI application launch is not exposed over MCP v1",
    ),
    unsupported_action(
        "ui.windows",
        "Enumerate desktop windows (not exposed over MCP v1).",
        EffectClass::ReadOnly,
        &["ui", "window", "windows", "desktop", "screen", "compositor"],
        "window enumeration is not exposed over MCP v1 and never exposes trusted prompts",
    ),
    unsupported_action(
        "mission.undo",
        "Undo a previously merged mission (not exposed over MCP v1).",
        EffectClass::StagedWrite,
        &["mission", "undo", "revert", "rollback"],
        "post-merge mission undo is not yet exposed over MCP v1; use mission.abandon before merge",
    ),
];

/// Looks up a descriptor in [`RAI_ACTION_CATALOG`] by either `action_id` or canonical `tool_name`.
pub fn find_action_descriptor(id_or_tool: &str) -> Option<&'static RaiActionDescriptor> {
    find_descriptor_in_catalog(RAI_ACTION_CATALOG, id_or_tool)
}

/// Looks up a descriptor in `catalog` by either `action_id` or canonical `tool_name`.
pub fn find_descriptor_in_catalog<'a>(
    catalog: &'a [RaiActionDescriptor],
    id_or_tool: &str,
) -> Option<&'a RaiActionDescriptor> {
    catalog
        .iter()
        .find(|d| d.action_id == id_or_tool || d.tool_name == Some(id_or_tool))
}

/// Computes a deterministic 16-hex-character FNV-1a revision over a descriptor's identity,
/// canonical tool binding, serialized JSON Schema, effect class, domain, and metadata.
///
/// Any schema, handler, or effect-class modification invalidates previously cached revisions.
pub fn descriptor_revision(desc: &RaiActionDescriptor) -> String {
    let mut hash = FNV1A_64_OFFSET;
    hash = fnv64_str(hash, desc.action_id);
    hash = fnv64_str(hash, desc.tool_name.unwrap_or(""));
    let schema_json = desc
        .tool_name
        .and_then(find_tool)
        .map(|spec| serialize_json(&spec.input_schema()))
        .unwrap_or_default();
    hash = fnv64_str(hash, &schema_json);
    hash = fnv64_str(hash, desc.effect_class.as_str());
    hash = fnv64_str(hash, desc.execution_domain.as_str());
    hash = fnv64_str(hash, desc.summary);
    hash = fnv64_str(hash, desc.unsupported_reason.unwrap_or(""));
    format!("{hash:016x}")
}

fn fnv64_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV1A_64_PRIME);
    }
    h
}

fn fnv64_str(h: u64, s: &str) -> u64 {
    let h = fnv64_bytes(h, &(s.len() as u64).to_le_bytes());
    let h = fnv64_bytes(h, s.as_bytes());
    fnv64_bytes(h, &[0xff])
}
