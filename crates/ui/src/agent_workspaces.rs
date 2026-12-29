// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Isolated Observable & Human-Takeover Agent Workspaces (`#254`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0006`, `ADR-0007`):
//! - **Separate Desktop != Security Boundary (`separate_desktop_is_not_security_boundary == true`):**
//!   Virtual desktops are presentation organization only. Ownership, surface targeting,
//!   clipboard isolation, and RBus/compositor enforcement follow the workspace binding even
//!   when a window moves across virtual desktops.
//! - **Semantic Action Dispatch Default (`InputDispatchMode::SemanticActionDefault`):**
//!   Typed semantic/RBus actions are the default and lower-overhead path; surface-scoped
//!   virtual pointers are strictly confined to explicitly authorized agent surfaces.
//! - **Unconditional Physical Input Supremacy (`InputOrigin::Hardware`):**
//!   Human hardware input always wins. Agent virtual input can NEVER steal human focus,
//!   inject keystrokes into a human editor, cross clipboards, confirm a Trusted System
//!   Prompt, dismiss the lock screen, or consume reserved human shortcuts (`Super+*`,
//!   `Alt+Tab`, `Ctrl+Alt+Del`, `Esc` cancel).
//! - **Mid-Drag Takeover, Session Revocation & Lock Drain:**
//!   `take_over`, `revoke_session`, `on_screen_lock`, and activating a Trusted System Prompt
//!   immediately drain and discard all pending synthetic input events and abort active
//!   synthetic drags so zero stale events can ever land in a reassigned window or prompt.
//! - **Clean Edition Compatibility:** Compiles and runs identically under `--no-default-features`
//!   (0% AI, 100% offline manual workflow).

mod benchmark;
mod dispatch;
mod lifecycle;
mod manager;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::input::{KEY_DELETE, KEY_ESC, KEY_TAB, Modifiers, MouseButton};
use crate::semantic::{NodeId, WindowId};
use crate::surface::Rect;

pub use benchmark::{
    ContentionBenchmarkReport, DispatchModeMetrics, measure_contention_and_dispatch,
};
pub use manager::AgentWorkspaceManager;

/// Stable schema identifier for RusticOS Isolated Agent Workspaces (`#254`).
pub const AGENT_WORKSPACES_SCHEMA: &str = "rustic-agent-workspaces-v1";
/// Maximum simultaneous workspaces (human + agent) managed concurrently.
pub const MAX_AGENT_WORKSPACES: usize = 16;
/// Maximum queued synthetic input events buffered per agent workspace.
pub const MAX_QUEUED_SYNTHETIC_EVENTS: usize = 64;
/// Maximum tracked in-flight effects retained per workspace.
pub const MAX_IN_FLIGHT_EFFECTS: usize = 32;
/// Maximum bounded audit records retained in [`AgentWorkspaceManager`].
pub const MAX_WORKSPACE_AUDIT_LOG: usize = 128;
/// Maximum allocated surface + buffer bytes permitted for one workspace (`64 MiB`).
pub const MAX_SURFACE_BYTES_PER_WORKSPACE: usize = 64 * 1024 * 1024;
/// Maximum clipboard bytes stored in a workspace's isolated clipboard buffer.
pub const MAX_WORKSPACE_CLIPBOARD_BYTES: usize = 8_192;

/// Unique monotonic identifier for a human or isolated agent workspace.
pub type WorkspaceId = u64;
/// Unique monotonic identifier for a workspace-bound surface allocation.
pub type SurfaceId = u64;
/// Unique monotonic identifier for a tracked in-flight workspace effect.
pub type EffectId = u64;

/// Authoritative owner binding for a workspace (`#254`, `ADR-0002`, `ADR-0007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkspaceOwner {
    /// Interactive human operator workspace (physical hardware input authority).
    Human,
    /// Isolated agent workspace bound to an explicit `(session_id, mission_id)` pair.
    Agent { session_id: u64, mission_id: u64 },
}

impl WorkspaceOwner {
    /// Returns `true` when this workspace is owned by the interactive human operator.
    pub const fn is_human(self) -> bool {
        matches!(self, Self::Human)
    }

    /// Returns `true` when this workspace is owned by an isolated agent session/mission.
    pub const fn is_agent(self) -> bool {
        matches!(self, Self::Agent { .. })
    }

    /// Returns `(session_id, mission_id)` for agent owners, or `None` for human workspaces.
    pub const fn agent_ids(self) -> Option<(u64, u64)> {
        match self {
            Self::Human => None,
            Self::Agent {
                session_id,
                mission_id,
            } => Some((session_id, mission_id)),
        }
    }

    /// Canonical short owner kind tag (`"human"` or `"agent"`).
    pub const fn kind_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent { .. } => "agent",
        }
    }
}

/// Dispatch mechanism used to drive an isolated agent workspace (`#254`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum InputDispatchMode {
    /// Default preferred mode: typed semantic/RBus action invocation without pixel guessing.
    #[default]
    SemanticActionDefault,
    /// Fallback mode: independent virtual pointer strictly confined to authorized agent surfaces.
    SurfaceScopedVirtualPointer,
}

impl InputDispatchMode {
    /// Canonical lowercase identifier for telemetry, docs, and overview badges.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SemanticActionDefault => "semantic_action_default",
            Self::SurfaceScopedVirtualPointer => "surface_scoped_virtual_pointer",
        }
    }

    /// Human-readable label for overview cards and screen-reader announcements.
    pub const fn label(self) -> &'static str {
        match self {
            Self::SemanticActionDefault => "Semantic action (default)",
            Self::SurfaceScopedVirtualPointer => "Surface-scoped virtual pointer",
        }
    }
}

/// Lifecycle state of a workspace tracked by [`AgentWorkspaceManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkspaceLifecycleState {
    Active,
    Observed,
    Paused,
    HumanTakenOver,
    SessionRevoked,
    Stopped,
}

impl WorkspaceLifecycleState {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Observed => "observed",
            Self::Paused => "paused",
            Self::HumanTakenOver => "human_taken_over",
            Self::SessionRevoked => "session_revoked",
            Self::Stopped => "stopped",
        }
    }

    /// Human-readable status label for Mission Control and screen-reader output.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Observed => "Observing",
            Self::Paused => "Paused",
            Self::HumanTakenOver => "Human Takeover (Worker Suspended)",
            Self::SessionRevoked => "Session Revoked",
            Self::Stopped => "Stopped",
        }
    }

    /// Returns `true` only when an agent worker is allowed to dispatch synthetic operations.
    pub const fn allows_agent_dispatch(self) -> bool {
        matches!(self, Self::Active | Self::Observed)
    }
}

/// Keyboard-accessible and screen-reader-announced control in the labeled workspace overview.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OverviewControl {
    Observe,
    Pause,
    TakeOver,
    ReleaseControl,
    Stop,
}

impl OverviewControl {
    /// Canonical action identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Pause => "pause",
            Self::TakeOver => "take_over",
            Self::ReleaseControl => "release_control",
            Self::Stop => "stop",
        }
    }

    /// Human-readable button and screen-reader label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Observe => "Observe",
            Self::Pause => "Pause",
            Self::TakeOver => "Take Over",
            Self::ReleaseControl => "Release Control",
            Self::Stop => "Stop",
        }
    }

    /// Single-key mnemonic hint when the workspace overview card has keyboard focus.
    pub const fn shortcut_key(self) -> char {
        match self {
            Self::Observe => 'o',
            Self::Pause => 'p',
            Self::TakeOver => 't',
            Self::ReleaseControl => 'r',
            Self::Stop => 's',
        }
    }

    /// Returns `true` when this control mutates authority/execution state and therefore requires
    /// [`crate::InputOrigin::Hardware`] (`ADR-0007`).
    pub const fn requires_hardware_origin(self) -> bool {
        !matches!(self, Self::Observe)
    }
}

/// Explicit security honesty invariants exported by [`AgentWorkspaceManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkspaceSecurityInvariants {
    pub schema_version: &'static str,
    /// Structural honesty guarantee: separate virtual desktops are NOT a security boundary.
    pub separate_desktop_is_not_security_boundary: bool,
    /// Default dispatch mechanism prefers typed semantic actions over virtual pointers.
    pub default_dispatch_mode: InputDispatchMode,
    /// Hardware input from the human operator unconditionally preempts agent virtual input.
    pub physical_input_unconditionally_authoritative: bool,
}

/// Compositor/RBus surface binding owned by one workspace.
///
/// Moving the window across virtual desktops updates `virtual_desktop` ONLY and NEVER alters
/// `workspace_id`, `space_id`, `owner`, or `rbus_enforcement_token`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceBinding {
    pub surface_id: SurfaceId,
    pub workspace_id: WorkspaceId,
    pub window_id: WindowId,
    pub space_id: u32,
    pub owner: WorkspaceOwner,
    pub virtual_desktop: u8,
    pub bounds: Rect,
    pub allocated_bytes: usize,
    pub authorized_for_virtual_pointer: bool,
    pub rbus_enforcement_token: u64,
}

/// Active synthetic pointer drag inside an authorized agent surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSyntheticDrag {
    pub surface_id: SurfaceId,
    pub window_id: WindowId,
    pub origin_x: i32,
    pub origin_y: i32,
    pub current_x: i32,
    pub current_y: i32,
    pub payload: String,
    pub started_tick: u64,
}

/// Tracked in-flight side effect surfaced to the human operator on [`AgentWorkspaceManager::take_over`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightEffect {
    pub effect_id: EffectId,
    pub workspace_id: WorkspaceId,
    pub target_window: WindowId,
    pub description: String,
    pub target_resource: String,
    pub dispatch_mode: InputDispatchMode,
    pub started_tick: u64,
    pub aborted: bool,
}

/// Synthetic event submitted by an agent worker targeting one of its authorized surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentSyntheticEvent {
    SemanticAction {
        action: String,
        target_node: NodeId,
        arg: String,
        target_resource: String,
    },
    VirtualPointerMove {
        x: i32,
        y: i32,
    },
    VirtualPointerClick {
        x: i32,
        y: i32,
        button: MouseButton,
    },
    VirtualDragStart {
        x: i32,
        y: i32,
        payload: String,
    },
    VirtualDragStep {
        x: i32,
        y: i32,
    },
    VirtualDragDrop {
        x: i32,
        y: i32,
    },
    VirtualKey {
        code: u16,
        ch: Option<char>,
        modifiers: Modifiers,
    },
    ClipboardWrite {
        text: String,
    },
    ClipboardRead,
}

impl AgentSyntheticEvent {
    /// Returns the required [`InputDispatchMode`] for this synthetic event.
    pub const fn dispatch_mode(&self) -> InputDispatchMode {
        match self {
            Self::SemanticAction { .. } | Self::ClipboardWrite { .. } | Self::ClipboardRead => {
                InputDispatchMode::SemanticActionDefault
            }
            Self::VirtualPointerMove { .. }
            | Self::VirtualPointerClick { .. }
            | Self::VirtualDragStart { .. }
            | Self::VirtualDragStep { .. }
            | Self::VirtualDragDrop { .. }
            | Self::VirtualKey { .. } => InputDispatchMode::SurfaceScopedVirtualPointer,
        }
    }

    /// Short description used for overview active-action display and audit trails.
    pub fn summary(&self) -> &'static str {
        match self {
            Self::SemanticAction { .. } => "semantic_action",
            Self::VirtualPointerMove { .. } => "virtual_pointer_move",
            Self::VirtualPointerClick { .. } => "virtual_pointer_click",
            Self::VirtualDragStart { .. } => "virtual_drag_start",
            Self::VirtualDragStep { .. } => "virtual_drag_step",
            Self::VirtualDragDrop { .. } => "virtual_drag_drop",
            Self::VirtualKey { .. } => "virtual_key",
            Self::ClipboardWrite { .. } => "clipboard_write",
            Self::ClipboardRead => "clipboard_read",
        }
    }
}

/// Queued synthetic input record waiting for dispatch inside an agent workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedSyntheticEvent {
    pub seq: u64,
    pub target_window: WindowId,
    pub event: AgentSyntheticEvent,
    pub enqueued_tick: u64,
}

/// Physical hardware input submitted by the human operator (`InputOrigin::Hardware`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HumanInputEvent {
    TypeChar {
        ch: char,
        modifiers: Modifiers,
    },
    KeyPress {
        code: u16,
        modifiers: Modifiers,
    },
    FocusWindow {
        window_id: WindowId,
        node_id: NodeId,
    },
    SelectText {
        start: usize,
        end: usize,
    },
    ClipboardCopy {
        text: String,
    },
    ClipboardPaste,
}

/// Fresh post-takeover scope and grant proof required before an agent worker may resume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeGrantVerification {
    pub grant_id: u64,
    pub session_id: u64,
    pub mission_id: u64,
    pub space_id: u32,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub scope_digest: String,
}

/// Labeled workspace overview row returned for UI rendering and screen-reader announcements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverviewEntry {
    pub workspace_id: WorkspaceId,
    pub space_id: u32,
    pub session_id: u64,
    pub mission_id: u64,
    pub owner: WorkspaceOwner,
    pub label: String,
    pub state: WorkspaceLifecycleState,
    pub active_action: String,
    pub virtual_desktop: u8,
    pub surface_count: usize,
    pub surface_bytes: usize,
    pub frame_time_us: u64,
    pub input_latency_us: u64,
    pub queued_synthetic_events: usize,
    pub active_drag: bool,
    pub in_flight_effects: usize,
    pub dispatch_mode: InputDispatchMode,
    pub available_controls: Vec<OverviewControl>,
    pub a11y_status: String,
}

/// Structured report emitted when a human operator invokes [`AgentWorkspaceManager::take_over`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakeoverReport {
    pub workspace_id: WorkspaceId,
    pub space_id: u32,
    pub session_id: u64,
    pub mission_id: u64,
    pub drained_synthetic_events: usize,
    pub aborted_active_drag: Option<ActiveSyntheticDrag>,
    pub worker_suspended: bool,
    pub resume_requires_fresh_scope_check: bool,
    pub in_flight_effects: Vec<InFlightEffect>,
    pub takeover_tick: u64,
    pub a11y_announcement: String,
}

/// Structured report emitted on session revocation, screen lock, or Trusted System Prompt drain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticDrainReport {
    pub affected_workspaces: Vec<WorkspaceId>,
    pub drained_synthetic_events: usize,
    pub aborted_drags: usize,
    pub suspended_workers: usize,
    pub reason: String,
}

/// Structured resource-reclamation report emitted when an agent workspace stops or exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopWorkspaceReport {
    pub workspace_id: WorkspaceId,
    pub space_id: u32,
    pub allocated_bytes: usize,
    pub reclaimed_bytes: usize,
    pub drained_synthetic_events: usize,
    pub aborted_drag: bool,
    pub aborted_effects: usize,
    pub stop_latency_us: u64,
    pub all_memory_reclaimed: bool,
}

/// Result of dispatching one physical hardware human input event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanInputOutcome {
    pub workspace_id: WorkspaceId,
    pub focused_window: Option<WindowId>,
    pub focused_node: NodeId,
    pub reserved_shortcut_handled: Option<&'static str>,
    pub input_latency_us: u64,
}

/// Result of dispatching one authorized agent operation inside an agent workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDispatchOutcome {
    pub workspace_id: WorkspaceId,
    pub target_window: WindowId,
    pub space_id: u32,
    pub dispatch_mode: InputDispatchMode,
    pub executed_action: String,
    pub frame_time_us: u64,
    pub input_latency_us: u64,
    pub effect_id: Option<EffectId>,
}

/// Bounded security/lifecycle audit record inside [`AgentWorkspaceManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceAuditEvent {
    pub seq: u64,
    pub tick: u64,
    pub workspace_id: Option<WorkspaceId>,
    pub space_id: Option<u32>,
    pub kind: &'static str,
    pub detail: String,
}

/// Fail-closed error returned by [`AgentWorkspaceManager`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentWorkspaceError {
    WorkspaceNotFound(WorkspaceId),
    CapacityExceeded,
    InvalidBinding(&'static str),
    InvalidDesktopIndex(u8),
    SurfaceNotFound(WindowId),
    SurfaceAlreadyBound(WindowId),
    MemoryQuotaExceeded {
        workspace_id: WorkspaceId,
        requested: usize,
        limit: usize,
    },
    UnauthorizedSurfaceTarget {
        workspace_id: WorkspaceId,
        target_window: WindowId,
    },
    HumanFocusProtected {
        target_window: WindowId,
    },
    ProtectedPromptDenied,
    LockScreenProtected,
    ReservedShortcutProtected(&'static str),
    HardwareOriginRequired,
    CrossWorkspaceClipboardDenied {
        source_workspace: WorkspaceId,
        target_workspace: WorkspaceId,
    },
    WorkspaceSuspended {
        workspace_id: WorkspaceId,
        state: WorkspaceLifecycleState,
    },
    SessionRevoked(u64),
    FreshScopeGrantRequired(&'static str),
    QueueFull(WorkspaceId),
}

impl fmt::Display for AgentWorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WorkspaceNotFound(id) => write!(f, "workspace {id} not found"),
            Self::CapacityExceeded => write!(f, "maximum workspace capacity reached"),
            Self::InvalidBinding(reason) => write!(f, "invalid workspace binding: {reason}"),
            Self::InvalidDesktopIndex(ws) => write!(f, "invalid virtual desktop index {ws}"),
            Self::SurfaceNotFound(wid) => write!(f, "surface window {wid} not found"),
            Self::SurfaceAlreadyBound(wid) => write!(f, "window {wid} is already bound"),
            Self::MemoryQuotaExceeded {
                workspace_id,
                requested,
                limit,
            } => write!(
                f,
                "workspace {workspace_id} memory quota exceeded ({requested} > {limit} bytes)"
            ),
            Self::UnauthorizedSurfaceTarget {
                workspace_id,
                target_window,
            } => write!(
                f,
                "workspace {workspace_id} denied virtual input targeting unauthorized window {target_window}"
            ),
            Self::HumanFocusProtected { target_window } => write!(
                f,
                "human focus and window {target_window} cannot be targeted by agent virtual input"
            ),
            Self::ProtectedPromptDenied => {
                f.write_str("ADR-0007 Trusted System Prompt rejects all agent and synthetic input")
            }
            Self::LockScreenProtected => {
                f.write_str("lock screen rejects all agent and synthetic input")
            }
            Self::ReservedShortcutProtected(shortcut) => {
                write!(
                    f,
                    "reserved human shortcut {shortcut} cannot be consumed by agent input"
                )
            }
            Self::HardwareOriginRequired => {
                f.write_str("operation requires physical InputOrigin::Hardware")
            }
            Self::CrossWorkspaceClipboardDenied {
                source_workspace,
                target_workspace,
            } => write!(
                f,
                "cross-workspace clipboard access denied ({source_workspace} -> {target_workspace})"
            ),
            Self::WorkspaceSuspended {
                workspace_id,
                state,
            } => write!(
                f,
                "workspace {workspace_id} is suspended ({}) and cannot accept agent input",
                state.as_str()
            ),
            Self::SessionRevoked(sid) => write!(f, "agent session {sid} has been revoked"),
            Self::FreshScopeGrantRequired(reason) => {
                write!(
                    f,
                    "fresh post-takeover scope/grant verification required: {reason}"
                )
            }
            Self::QueueFull(id) => write!(f, "synthetic input queue full for workspace {id}"),
        }
    }
}

impl core::error::Error for AgentWorkspaceError {}

/// Returns the reserved human shortcut name if `(code, modifiers)` matches a protected global
/// shortcut that agent virtual input may NEVER consume or inject (`Super+*`, `Alt+Tab`,
/// `Ctrl+Alt+Del`, or `Esc` cancel).
pub const fn detect_reserved_human_shortcut(
    code: u16,
    modifiers: Modifiers,
) -> Option<&'static str> {
    if modifiers.meta {
        return Some("Super+*");
    }
    if modifiers.alt && code == KEY_TAB {
        return Some("Alt+Tab");
    }
    if modifiers.ctrl && modifiers.alt && code == KEY_DELETE {
        return Some("Ctrl+Alt+Del");
    }
    if code == KEY_ESC {
        return Some("Esc");
    }
    None
}
