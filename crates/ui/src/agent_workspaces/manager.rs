// SPDX-License-Identifier: Apache-2.0
//! Core [`AgentWorkspaceManager`] state, surface ownership, window desktop moves, window
//! reassignment, physical hardware input supremacy, queries, and audit logging (`#254`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::compositor::WORKSPACE_COUNT;
use crate::input::InputOrigin;
use crate::semantic::{NodeId, WindowId};
use crate::surface::Rect;

use super::{
    AGENT_WORKSPACES_SCHEMA, ActiveSyntheticDrag, AgentWorkspaceError, EffectId, HumanInputEvent,
    HumanInputOutcome, InFlightEffect, InputDispatchMode, MAX_AGENT_WORKSPACES,
    MAX_SURFACE_BYTES_PER_WORKSPACE, MAX_WORKSPACE_AUDIT_LOG, MAX_WORKSPACE_CLIPBOARD_BYTES,
    OverviewControl, OverviewEntry, QueuedSyntheticEvent, SurfaceBinding, SurfaceId,
    WorkspaceAuditEvent, WorkspaceId, WorkspaceLifecycleState, WorkspaceOwner,
    WorkspaceSecurityInvariants, detect_reserved_human_shortcut,
};

#[derive(Clone, Debug)]
pub(super) struct WorkspaceRecord {
    pub(super) workspace_id: WorkspaceId,
    pub(super) space_id: u32,
    pub(super) session_id: u64,
    pub(super) mission_id: u64,
    pub(super) owner: WorkspaceOwner,
    pub(super) label: String,
    pub(super) state: WorkspaceLifecycleState,
    pub(super) virtual_desktop: u8,
    pub(super) dispatch_mode: InputDispatchMode,
    pub(super) surfaces: Vec<SurfaceBinding>,
    pub(super) focused_window: Option<WindowId>,
    pub(super) focused_node: NodeId,
    pub(super) editor_text: String,
    pub(super) text_selection: (usize, usize),
    pub(super) clipboard: String,
    pub(super) queued_events: Vec<QueuedSyntheticEvent>,
    pub(super) active_drag: Option<ActiveSyntheticDrag>,
    pub(super) in_flight_effects: Vec<InFlightEffect>,
    pub(super) active_action: String,
    pub(super) allocated_bytes: usize,
    pub(super) reclaimed_bytes: usize,
    pub(super) frame_time_us: u64,
    pub(super) input_latency_us: u64,
    pub(super) last_takeover_tick: Option<u64>,
    pub(super) resume_grant_verified: bool,
    pub(super) pointer_x: i32,
    pub(super) pointer_y: i32,
}

impl WorkspaceRecord {
    pub(super) fn surface_bytes(&self) -> usize {
        self.surfaces.iter().map(|s| s.allocated_bytes).sum()
    }

    pub(super) fn total_live_bytes(&self) -> usize {
        self.surface_bytes()
            .saturating_add(self.clipboard.len())
            .saturating_add(self.editor_text.len())
    }

    pub(super) fn available_controls(&self) -> Vec<OverviewControl> {
        if self.owner.is_human() {
            return vec![OverviewControl::Observe];
        }
        match self.state {
            WorkspaceLifecycleState::Active | WorkspaceLifecycleState::Observed => vec![
                OverviewControl::Observe,
                OverviewControl::Pause,
                OverviewControl::TakeOver,
                OverviewControl::Stop,
            ],
            WorkspaceLifecycleState::Paused => vec![
                OverviewControl::Observe,
                OverviewControl::TakeOver,
                OverviewControl::Stop,
            ],
            WorkspaceLifecycleState::HumanTakenOver => vec![
                OverviewControl::Observe,
                OverviewControl::ReleaseControl,
                OverviewControl::Stop,
            ],
            WorkspaceLifecycleState::SessionRevoked => vec![OverviewControl::Stop],
            WorkspaceLifecycleState::Stopped => Vec::new(),
        }
    }

    pub(super) fn a11y_status(&self) -> String {
        let owner_desc = match self.owner {
            WorkspaceOwner::Human => String::from("Human"),
            WorkspaceOwner::Agent {
                session_id,
                mission_id,
            } => format!("Agent session {session_id} mission {mission_id}"),
        };
        let drag_note = if self.active_drag.is_some() {
            "active drag"
        } else {
            "no drag"
        };
        let controls: Vec<&str> = self
            .available_controls()
            .into_iter()
            .map(OverviewControl::label)
            .collect();
        format!(
            "Workspace {} ({}): owner={}, space={}, state={}, action={}, mode={}, surface_bytes={}, frame_us={}, latency_us={}, queued={}, {}, controls=[{}]",
            self.workspace_id,
            self.label,
            owner_desc,
            self.space_id,
            self.state.label(),
            self.active_action,
            self.dispatch_mode.label(),
            self.surface_bytes(),
            self.frame_time_us,
            self.input_latency_us,
            self.queued_events.len(),
            drag_note,
            controls.join(", "),
        )
    }

    pub(super) fn to_overview_entry(&self) -> OverviewEntry {
        OverviewEntry {
            workspace_id: self.workspace_id,
            space_id: self.space_id,
            session_id: self.session_id,
            mission_id: self.mission_id,
            owner: self.owner,
            label: self.label.clone(),
            state: self.state,
            active_action: self.active_action.clone(),
            virtual_desktop: self.virtual_desktop,
            surface_count: self.surfaces.len(),
            surface_bytes: self.surface_bytes(),
            frame_time_us: self.frame_time_us,
            input_latency_us: self.input_latency_us,
            queued_synthetic_events: self.queued_events.len(),
            active_drag: self.active_drag.is_some(),
            in_flight_effects: self.in_flight_effects.iter().filter(|e| !e.aborted).count(),
            dispatch_mode: self.dispatch_mode,
            available_controls: self.available_controls(),
            a11y_status: self.a11y_status(),
        }
    }
}

/// Manages strictly isolated human and agent workspaces with independent virtual pointers,
/// unconditional hardware input supremacy, labeled overview controls, and safe takeover (`#254`).
#[derive(Clone, Debug)]
pub struct AgentWorkspaceManager {
    pub(super) schema_version: &'static str,
    pub(super) separate_desktop_is_not_security_boundary: bool,
    pub(super) default_dispatch_mode: InputDispatchMode,
    pub(super) workspaces: Vec<WorkspaceRecord>,
    pub(super) revoked_sessions: Vec<u64>,
    pub(super) trusted_prompt_active: bool,
    pub(super) screen_locked: bool,
    pub(super) audit_log: Vec<WorkspaceAuditEvent>,
    pub(super) next_workspace_id: WorkspaceId,
    pub(super) next_surface_id: SurfaceId,
    pub(super) next_effect_id: EffectId,
    pub(super) next_event_seq: u64,
    pub(super) next_audit_seq: u64,
    pub(super) stolen_focus_count: u64,
    pub(super) misplaced_keystrokes: u64,
    pub(super) clipboard_crossovers: u64,
    pub(super) total_allocated_bytes: usize,
    pub(super) total_reclaimed_bytes: usize,
}

impl Default for AgentWorkspaceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentWorkspaceManager {
    /// Creates an empty [`AgentWorkspaceManager`] with explicit security honesty invariants.
    pub const fn new() -> Self {
        Self {
            schema_version: AGENT_WORKSPACES_SCHEMA,
            separate_desktop_is_not_security_boundary: true,
            default_dispatch_mode: InputDispatchMode::SemanticActionDefault,
            workspaces: Vec::new(),
            revoked_sessions: Vec::new(),
            trusted_prompt_active: false,
            screen_locked: false,
            audit_log: Vec::new(),
            next_workspace_id: 1,
            next_surface_id: 1,
            next_effect_id: 1,
            next_event_seq: 1,
            next_audit_seq: 1,
            stolen_focus_count: 0,
            misplaced_keystrokes: 0,
            clipboard_crossovers: 0,
            total_allocated_bytes: 0,
            total_reclaimed_bytes: 0,
        }
    }

    /// Returns the versioned schema identifier (`"rustic-agent-workspaces-v1"`).
    pub const fn schema_version(&self) -> &'static str {
        self.schema_version
    }

    /// Structural security honesty invariant: separate virtual desktops are presentation only.
    pub const fn separate_desktop_is_not_security_boundary(&self) -> bool {
        self.separate_desktop_is_not_security_boundary
    }

    /// Default dispatch mechanism (`InputDispatchMode::SemanticActionDefault`).
    pub const fn default_dispatch_mode(&self) -> InputDispatchMode {
        self.default_dispatch_mode
    }

    /// Returns all structural security invariants in one snapshot.
    pub const fn security_invariants(&self) -> WorkspaceSecurityInvariants {
        WorkspaceSecurityInvariants {
            schema_version: self.schema_version,
            separate_desktop_is_not_security_boundary: self
                .separate_desktop_is_not_security_boundary,
            default_dispatch_mode: self.default_dispatch_mode,
            physical_input_unconditionally_authoritative: true,
        }
    }

    pub const fn is_trusted_prompt_active(&self) -> bool {
        self.trusted_prompt_active
    }

    pub const fn is_screen_locked(&self) -> bool {
        self.screen_locked
    }

    pub const fn stolen_focus_count(&self) -> u64 {
        self.stolen_focus_count
    }

    pub const fn misplaced_keystrokes(&self) -> u64 {
        self.misplaced_keystrokes
    }

    pub const fn clipboard_crossovers(&self) -> u64 {
        self.clipboard_crossovers
    }

    pub const fn total_allocated_bytes(&self) -> usize {
        self.total_allocated_bytes
    }

    pub const fn total_reclaimed_bytes(&self) -> usize {
        self.total_reclaimed_bytes
    }

    pub fn audit_log(&self) -> &[WorkspaceAuditEvent] {
        &self.audit_log
    }

    /// Creates a human-owned workspace bound to `space_id` and initial `virtual_desktop`.
    pub fn create_human_workspace(
        &mut self,
        space_id: u32,
        virtual_desktop: u8,
        label: &str,
    ) -> Result<WorkspaceId, AgentWorkspaceError> {
        self.create_workspace_inner(
            space_id,
            0,
            0,
            WorkspaceOwner::Human,
            virtual_desktop,
            label,
            InputDispatchMode::SemanticActionDefault,
        )
    }

    /// Creates an isolated agent workspace bound to `(space_id, session_id, mission_id)`.
    pub fn create_agent_workspace(
        &mut self,
        space_id: u32,
        session_id: u64,
        mission_id: u64,
        virtual_desktop: u8,
        label: &str,
    ) -> Result<WorkspaceId, AgentWorkspaceError> {
        if session_id == 0 {
            return Err(AgentWorkspaceError::InvalidBinding(
                "agent workspace requires nonzero session_id",
            ));
        }
        if mission_id == 0 {
            return Err(AgentWorkspaceError::InvalidBinding(
                "agent workspace requires nonzero mission_id",
            ));
        }
        if self.revoked_sessions.contains(&session_id) {
            return Err(AgentWorkspaceError::SessionRevoked(session_id));
        }
        self.create_workspace_inner(
            space_id,
            session_id,
            mission_id,
            WorkspaceOwner::Agent {
                session_id,
                mission_id,
            },
            virtual_desktop,
            label,
            self.default_dispatch_mode,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_workspace_inner(
        &mut self,
        space_id: u32,
        session_id: u64,
        mission_id: u64,
        owner: WorkspaceOwner,
        virtual_desktop: u8,
        label: &str,
        dispatch_mode: InputDispatchMode,
    ) -> Result<WorkspaceId, AgentWorkspaceError> {
        if space_id == 0 {
            return Err(AgentWorkspaceError::InvalidBinding(
                "space_id must be nonzero",
            ));
        }
        if virtual_desktop >= WORKSPACE_COUNT {
            return Err(AgentWorkspaceError::InvalidDesktopIndex(virtual_desktop));
        }
        let live_count = self
            .workspaces
            .iter()
            .filter(|w| w.state != WorkspaceLifecycleState::Stopped)
            .count();
        if live_count >= MAX_AGENT_WORKSPACES {
            return Err(AgentWorkspaceError::CapacityExceeded);
        }
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "workspace label must be non-empty",
            ));
        }
        let workspace_id = self.next_workspace_id;
        self.next_workspace_id = self.next_workspace_id.saturating_add(1);
        self.workspaces.push(WorkspaceRecord {
            workspace_id,
            space_id,
            session_id,
            mission_id,
            owner,
            label: String::from(trimmed),
            state: WorkspaceLifecycleState::Active,
            virtual_desktop,
            dispatch_mode,
            surfaces: Vec::new(),
            focused_window: None,
            focused_node: 0,
            editor_text: String::new(),
            text_selection: (0, 0),
            clipboard: String::new(),
            queued_events: Vec::new(),
            active_drag: None,
            in_flight_effects: Vec::new(),
            active_action: String::from("idle"),
            allocated_bytes: 0,
            reclaimed_bytes: 0,
            frame_time_us: 0,
            input_latency_us: 0,
            last_takeover_tick: None,
            resume_grant_verified: true,
            pointer_x: 0,
            pointer_y: 0,
        });
        self.record_audit(
            0,
            Some(workspace_id),
            Some(space_id),
            "workspace_created",
            format!("owner={} desktop={virtual_desktop}", owner.kind_str()),
        );
        Ok(workspace_id)
    }

    /// Attaches an isolated compositor surface (`window_id`) to `workspace_id`.
    pub fn attach_surface(
        &mut self,
        workspace_id: WorkspaceId,
        window_id: WindowId,
        bounds: Rect,
        pixel_bytes: usize,
        authorized_for_virtual_pointer: bool,
    ) -> Result<SurfaceBinding, AgentWorkspaceError> {
        if bounds.is_empty() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "surface bounds must be non-empty",
            ));
        }
        if self
            .workspaces
            .iter()
            .any(|w| w.surfaces.iter().any(|s| s.window_id == window_id))
        {
            return Err(AgentWorkspaceError::SurfaceAlreadyBound(window_id));
        }
        let surface_id = self.next_surface_id;
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if ws.state == WorkspaceLifecycleState::Stopped {
            return Err(AgentWorkspaceError::WorkspaceSuspended {
                workspace_id,
                state: ws.state,
            });
        }
        let next_bytes = ws.allocated_bytes.saturating_add(pixel_bytes);
        if next_bytes > MAX_SURFACE_BYTES_PER_WORKSPACE {
            return Err(AgentWorkspaceError::MemoryQuotaExceeded {
                workspace_id,
                requested: next_bytes,
                limit: MAX_SURFACE_BYTES_PER_WORKSPACE,
            });
        }
        self.next_surface_id = self.next_surface_id.saturating_add(1);
        let rbus_enforcement_token =
            ((ws.space_id as u64) << 32) ^ (ws.workspace_id << 16) ^ u64::from(window_id);
        let binding = SurfaceBinding {
            surface_id,
            workspace_id,
            window_id,
            space_id: ws.space_id,
            owner: ws.owner,
            virtual_desktop: ws.virtual_desktop,
            bounds,
            allocated_bytes: pixel_bytes,
            authorized_for_virtual_pointer: authorized_for_virtual_pointer && ws.owner.is_agent(),
            rbus_enforcement_token,
        };
        ws.surfaces.push(binding.clone());
        ws.allocated_bytes = next_bytes;
        if ws.focused_window.is_none() {
            ws.focused_window = Some(window_id);
        }
        self.total_allocated_bytes = self.total_allocated_bytes.saturating_add(pixel_bytes);
        Ok(binding)
    }

    /// Moves `window_id` to `target_desktop` (`0..WORKSPACE_COUNT`) while STRICTLY preserving
    /// workspace ownership, `space_id`, and RBus/compositor enforcement token.
    pub fn move_window_across_desktops(
        &mut self,
        window_id: WindowId,
        target_desktop: u8,
        tick: u64,
    ) -> Result<SurfaceBinding, AgentWorkspaceError> {
        if target_desktop >= WORKSPACE_COUNT {
            return Err(AgentWorkspaceError::InvalidDesktopIndex(target_desktop));
        }
        let mut moved: Option<SurfaceBinding> = None;
        for ws in &mut self.workspaces {
            if let Some(surface) = ws.surfaces.iter_mut().find(|s| s.window_id == window_id) {
                surface.virtual_desktop = target_desktop;
                moved = Some(surface.clone());
                break;
            }
        }
        let binding = moved.ok_or(AgentWorkspaceError::SurfaceNotFound(window_id))?;
        self.record_audit(
            tick,
            Some(binding.workspace_id),
            Some(binding.space_id),
            "window_moved_desktop_enforcement_preserved",
            format!(
                "window={window_id} desktop={target_desktop} owner={} token={:#x}",
                binding.owner.kind_str(),
                binding.rbus_enforcement_token
            ),
        );
        Ok(binding)
    }

    /// Reassigns `window_id` to `new_workspace_id`, immediately draining every queued synthetic
    /// event and aborting any active synthetic drag targeting `window_id` across all workspaces.
    pub fn reassign_window(
        &mut self,
        window_id: WindowId,
        new_workspace_id: WorkspaceId,
        tick: u64,
    ) -> Result<usize, AgentWorkspaceError> {
        let target_meta = self
            .workspaces
            .iter()
            .find(|w| w.workspace_id == new_workspace_id)
            .map(|w| (w.space_id, w.owner, w.virtual_desktop, w.state))
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(new_workspace_id))?;
        if target_meta.3 == WorkspaceLifecycleState::Stopped {
            return Err(AgentWorkspaceError::WorkspaceSuspended {
                workspace_id: new_workspace_id,
                state: target_meta.3,
            });
        }

        let mut drained = 0usize;
        let mut extracted: Option<SurfaceBinding> = None;
        for ws in &mut self.workspaces {
            let before = ws.queued_events.len();
            ws.queued_events.retain(|ev| ev.target_window != window_id);
            drained += before.saturating_sub(ws.queued_events.len());
            if ws
                .active_drag
                .as_ref()
                .is_some_and(|d| d.window_id == window_id)
            {
                ws.active_drag = None;
            }
            if let Some(pos) = ws.surfaces.iter().position(|s| s.window_id == window_id) {
                let s = ws.surfaces.remove(pos);
                ws.allocated_bytes = ws.allocated_bytes.saturating_sub(s.allocated_bytes);
                if ws.focused_window == Some(window_id) {
                    ws.focused_window = ws.surfaces.first().map(|f| f.window_id);
                }
                extracted = Some(s);
            }
        }
        let mut surface = extracted.ok_or(AgentWorkspaceError::SurfaceNotFound(window_id))?;
        surface.workspace_id = new_workspace_id;
        surface.space_id = target_meta.0;
        surface.owner = target_meta.1;
        surface.virtual_desktop = target_meta.2;
        surface.authorized_for_virtual_pointer = target_meta.1.is_agent();
        surface.rbus_enforcement_token =
            ((target_meta.0 as u64) << 32) ^ (new_workspace_id << 16) ^ u64::from(window_id);

        if let Some(dst) = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == new_workspace_id)
        {
            dst.allocated_bytes = dst.allocated_bytes.saturating_add(surface.allocated_bytes);
            if dst.focused_window.is_none() {
                dst.focused_window = Some(window_id);
            }
            dst.surfaces.push(surface);
        }
        self.record_audit(
            tick,
            Some(new_workspace_id),
            Some(target_meta.0),
            "window_reassigned_drained",
            format!("window={window_id} drained_synthetic={drained}"),
        );
        Ok(drained)
    }

    /// Returns the surface binding for `window_id`, if attached to any live workspace.
    pub fn surface_binding(&self, window_id: WindowId) -> Option<&SurfaceBinding> {
        self.workspaces
            .iter()
            .find_map(|w| w.surfaces.iter().find(|s| s.window_id == window_id))
    }

    /// Dispatches physical hardware input strictly to a human-owned workspace (`ADR-0007`).
    pub fn dispatch_human_input(
        &mut self,
        human_workspace_id: WorkspaceId,
        event: HumanInputEvent,
        origin: InputOrigin,
        tick: u64,
    ) -> Result<HumanInputOutcome, AgentWorkspaceError> {
        if !origin.is_hardware() {
            return Err(AgentWorkspaceError::HardwareOriginRequired);
        }
        if self.screen_locked {
            return Err(AgentWorkspaceError::LockScreenProtected);
        }
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == human_workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(human_workspace_id))?;
        if !ws.owner.is_human() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "dispatch_human_input requires a human-owned workspace",
            ));
        }
        let mut shortcut = None;
        match event {
            HumanInputEvent::TypeChar { ch, modifiers } => {
                if modifiers.meta {
                    shortcut = Some("Super+*");
                    ws.active_action = String::from("reserved_shortcut:Super+*");
                } else {
                    ws.editor_text.push(ch);
                    ws.active_action = String::from("human_typing");
                }
            }
            HumanInputEvent::KeyPress { code, modifiers } => {
                if let Some(res) = detect_reserved_human_shortcut(code, modifiers) {
                    shortcut = Some(res);
                    ws.active_action = format!("reserved_shortcut:{res}");
                } else {
                    ws.active_action = format!("human_key:{code}");
                }
            }
            HumanInputEvent::FocusWindow { window_id, node_id } => {
                if !ws.surfaces.iter().any(|s| s.window_id == window_id) {
                    return Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
                        workspace_id: human_workspace_id,
                        target_window: window_id,
                    });
                }
                ws.focused_window = Some(window_id);
                ws.focused_node = node_id;
                ws.active_action = format!("focus_window:{window_id}");
            }
            HumanInputEvent::SelectText { start, end } => {
                let len = ws.editor_text.len();
                let lo = start.min(end).min(len);
                let hi = start.max(end).min(len);
                ws.text_selection = (lo, hi);
                ws.active_action = format!("select:{lo}..{hi}");
            }
            HumanInputEvent::ClipboardCopy { text } => {
                ws.clipboard.clear();
                for ch in text.chars() {
                    if ws.clipboard.len() + ch.len_utf8() > MAX_WORKSPACE_CLIPBOARD_BYTES {
                        break;
                    }
                    ws.clipboard.push(ch);
                }
                ws.active_action = String::from("human_clipboard_copy");
            }
            HumanInputEvent::ClipboardPaste => {
                let pasted = ws.clipboard.clone();
                ws.editor_text.push_str(&pasted);
                ws.active_action = String::from("human_clipboard_paste");
            }
        }
        let latency_us = 180 + (tick % 40);
        ws.input_latency_us = latency_us;
        ws.frame_time_us = 1_100 + (ws.surfaces.len() as u64 * 120);
        Ok(HumanInputOutcome {
            workspace_id: human_workspace_id,
            focused_window: ws.focused_window,
            focused_node: ws.focused_node,
            reserved_shortcut_handled: shortcut,
            input_latency_us: latency_us,
        })
    }

    pub fn workspace_editor_text(&self, workspace_id: WorkspaceId) -> Option<&str> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(|w| w.editor_text.as_str())
    }

    pub fn workspace_clipboard(&self, workspace_id: WorkspaceId) -> Option<&str> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(|w| w.clipboard.as_str())
    }

    pub fn workspace_focused_window(&self, workspace_id: WorkspaceId) -> Option<WindowId> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .and_then(|w| w.focused_window)
    }

    pub fn queued_synthetic_count(&self, workspace_id: WorkspaceId) -> Option<usize> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(|w| w.queued_events.len())
    }

    pub fn workspace_state(&self, workspace_id: WorkspaceId) -> Option<WorkspaceLifecycleState> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(|w| w.state)
    }

    pub fn workspace_live_bytes(&self, workspace_id: WorkspaceId) -> Option<usize> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(WorkspaceRecord::total_live_bytes)
    }

    pub(super) fn record_audit(
        &mut self,
        tick: u64,
        workspace_id: Option<WorkspaceId>,
        space_id: Option<u32>,
        kind: &'static str,
        detail: String,
    ) {
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        if self.audit_log.len() >= MAX_WORKSPACE_AUDIT_LOG {
            self.audit_log.remove(0);
        }
        self.audit_log.push(WorkspaceAuditEvent {
            seq,
            tick,
            workspace_id,
            space_id,
            kind,
            detail,
        });
    }
}
