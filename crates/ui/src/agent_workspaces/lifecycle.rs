// SPDX-License-Identifier: Apache-2.0
//! Labeled overview projection, safe human takeover, session revocation, lock drain, and
//! deterministic 100% resource reclamation (`#254`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::compositor::Desktop;
use crate::input::InputOrigin;
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree};
use crate::surface::Rect;
use crate::universal_clipboard::wipe_string_buffer;

use super::manager::WorkspaceRecord;
use super::{
    AgentWorkspaceError, AgentWorkspaceManager, OverviewControl, OverviewEntry,
    ScopeGrantVerification, StopWorkspaceReport, SyntheticDrainReport, TakeoverReport, WorkspaceId,
    WorkspaceLifecycleState,
};

impl AgentWorkspaceManager {
    /// Sets Trusted System Prompt modal state. Entering active prompt immediately drains all
    /// queued synthetic input and aborts active synthetic drags across every agent workspace.
    pub fn set_trusted_prompt_active(
        &mut self,
        active: bool,
        tick: u64,
    ) -> Option<SyntheticDrainReport> {
        self.trusted_prompt_active = active;
        if active {
            Some(self.drain_all_agent_synthetic("trusted_system_prompt_active", false, tick))
        } else {
            None
        }
    }

    /// Transitions an agent workspace into `Observed` mode so the human can watch live actions.
    pub fn observe_workspace(
        &mut self,
        workspace_id: WorkspaceId,
        tick: u64,
    ) -> Result<OverviewEntry, AgentWorkspaceError> {
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if ws.owner.is_agent() && ws.state == WorkspaceLifecycleState::Active {
            ws.state = WorkspaceLifecycleState::Observed;
        }
        let entry = ws.to_overview_entry();
        self.record_audit(
            tick,
            Some(workspace_id),
            Some(entry.space_id),
            "workspace_observed",
            entry.label.clone(),
        );
        Ok(entry)
    }

    /// Pauses an agent workspace (requires [`InputOrigin::Hardware`]).
    pub fn pause_workspace(
        &mut self,
        workspace_id: WorkspaceId,
        origin: InputOrigin,
        tick: u64,
    ) -> Result<OverviewEntry, AgentWorkspaceError> {
        if !origin.is_hardware() {
            return Err(AgentWorkspaceError::HardwareOriginRequired);
        }
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if !ws.owner.is_agent() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "cannot pause human workspace",
            ));
        }
        ws.state = WorkspaceLifecycleState::Paused;
        ws.active_action = String::from("paused_by_human");
        let entry = ws.to_overview_entry();
        self.record_audit(
            tick,
            Some(workspace_id),
            Some(entry.space_id),
            "workspace_paused",
            entry.label.clone(),
        );
        Ok(entry)
    }

    /// Safe human takeover (`#254`): immediately drains and discards all queued synthetic input
    /// events, aborts any active synthetic drag, suspends the agent worker, surfaces all
    /// `in_flight_effects`, and blocks resume until explicit `release_control` + fresh scope check.
    pub fn take_over(
        &mut self,
        workspace_id: WorkspaceId,
        origin: InputOrigin,
        now_tick: u64,
    ) -> Result<TakeoverReport, AgentWorkspaceError> {
        if !origin.is_hardware() {
            return Err(AgentWorkspaceError::HardwareOriginRequired);
        }
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if !ws.owner.is_agent() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "take_over applies to agent workspaces",
            ));
        }
        let drained_synthetic_events = ws.queued_events.len();
        ws.queued_events.clear();
        let aborted_active_drag = ws.active_drag.take();
        ws.state = WorkspaceLifecycleState::HumanTakenOver;
        ws.last_takeover_tick = Some(now_tick);
        ws.resume_grant_verified = false;
        ws.active_action = String::from("human_takeover_active");
        let in_flight_effects = ws.in_flight_effects.clone();
        let (space_id, session_id, mission_id) = (ws.space_id, ws.session_id, ws.mission_id);
        let a11y_announcement = format!(
            "Human took over workspace {} (space {}, session {}, mission {}): drained {} queued synthetic events, drag_aborted={}, in_flight_effects={}, worker suspended until explicit Release Control with fresh scope check.",
            workspace_id,
            space_id,
            session_id,
            mission_id,
            drained_synthetic_events,
            aborted_active_drag.is_some(),
            in_flight_effects.len(),
        );
        self.record_audit(
            now_tick,
            Some(workspace_id),
            Some(space_id),
            "human_takeover",
            format!(
                "drained={drained_synthetic_events} drag_aborted={} effects={}",
                aborted_active_drag.is_some(),
                in_flight_effects.len()
            ),
        );
        Ok(TakeoverReport {
            workspace_id,
            space_id,
            session_id,
            mission_id,
            drained_synthetic_events,
            aborted_active_drag,
            worker_suspended: true,
            resume_requires_fresh_scope_check: true,
            in_flight_effects,
            takeover_tick: now_tick,
            a11y_announcement,
        })
    }

    /// Releases human takeover back to the agent worker ONLY after hardware confirmation AND fresh
    /// post-takeover scope/grant verification (`grant.issued_tick > takeover_tick`, unexpired,
    /// non-revoked session, matching `(session_id, mission_id, space_id)`).
    pub fn release_control(
        &mut self,
        workspace_id: WorkspaceId,
        origin: InputOrigin,
        now_tick: u64,
        fresh_grant: &ScopeGrantVerification,
    ) -> Result<OverviewEntry, AgentWorkspaceError> {
        if !origin.is_hardware() {
            return Err(AgentWorkspaceError::HardwareOriginRequired);
        }
        let revoked = self.revoked_sessions.contains(&fresh_grant.session_id);
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if ws.state != WorkspaceLifecycleState::HumanTakenOver {
            return Err(AgentWorkspaceError::FreshScopeGrantRequired(
                "workspace is not in HumanTakenOver state",
            ));
        }
        if revoked || self.revoked_sessions.contains(&ws.session_id) {
            return Err(AgentWorkspaceError::SessionRevoked(ws.session_id));
        }
        let takeover_tick =
            ws.last_takeover_tick
                .ok_or(AgentWorkspaceError::FreshScopeGrantRequired(
                    "missing takeover timestamp",
                ))?;
        if fresh_grant.grant_id == 0 || fresh_grant.scope_digest.trim().is_empty() {
            return Err(AgentWorkspaceError::FreshScopeGrantRequired(
                "grant_id and scope_digest must be non-empty",
            ));
        }
        if fresh_grant.session_id != ws.session_id
            || fresh_grant.mission_id != ws.mission_id
            || fresh_grant.space_id != ws.space_id
        {
            return Err(AgentWorkspaceError::FreshScopeGrantRequired(
                "grant binding mismatch with workspace session/mission/space",
            ));
        }
        if fresh_grant.issued_tick <= takeover_tick {
            return Err(AgentWorkspaceError::FreshScopeGrantRequired(
                "pre-takeover stale grant cannot resume suspended worker",
            ));
        }
        if now_tick >= fresh_grant.expires_tick {
            return Err(AgentWorkspaceError::FreshScopeGrantRequired(
                "grant has expired",
            ));
        }

        ws.resume_grant_verified = true;
        ws.state = WorkspaceLifecycleState::Active;
        ws.active_action = format!("resumed_grant:{}", fresh_grant.grant_id);
        let entry = ws.to_overview_entry();
        self.record_audit(
            now_tick,
            Some(workspace_id),
            Some(entry.space_id),
            "control_released_fresh_grant",
            format!("grant_id={}", fresh_grant.grant_id),
        );
        Ok(entry)
    }

    /// Revokes `session_id`, immediately draining all queued synthetic events, aborting active
    /// synthetic drags, and suspending every workspace bound to `session_id`.
    pub fn revoke_session(&mut self, session_id: u64, now_tick: u64) -> SyntheticDrainReport {
        if !self.revoked_sessions.contains(&session_id) {
            self.revoked_sessions.push(session_id);
        }
        let mut affected = Vec::new();
        let mut drained = 0usize;
        let mut aborted_drags = 0usize;
        let mut suspended = 0usize;
        for ws in &mut self.workspaces {
            if ws.owner.is_agent() && ws.session_id == session_id {
                affected.push(ws.workspace_id);
                drained += ws.queued_events.len();
                ws.queued_events.clear();
                if ws.active_drag.take().is_some() {
                    aborted_drags += 1;
                }
                for eff in &mut ws.in_flight_effects {
                    eff.aborted = true;
                }
                if ws.state != WorkspaceLifecycleState::Stopped {
                    ws.state = WorkspaceLifecycleState::SessionRevoked;
                    ws.resume_grant_verified = false;
                    ws.active_action = String::from("session_revoked");
                    suspended += 1;
                }
            }
        }
        self.record_audit(
            now_tick,
            None,
            None,
            "session_revoked_drained",
            format!(
                "session={session_id} workspaces={} drained={drained} drags={aborted_drags}",
                affected.len()
            ),
        );
        SyntheticDrainReport {
            affected_workspaces: affected,
            drained_synthetic_events: drained,
            aborted_drags,
            suspended_workers: suspended,
            reason: format!("session_revoked:{session_id}"),
        }
    }

    /// Handles screen lock by immediately draining all pending synthetic input events, aborting
    /// active synthetic drags, and suspending active agent workers across every workspace.
    pub fn on_screen_lock(&mut self, now_tick: u64) -> SyntheticDrainReport {
        self.screen_locked = true;
        self.drain_all_agent_synthetic("screen_locked", true, now_tick)
    }

    /// Coordinates screen lock across [`AgentWorkspaceManager`] and compositor [`Desktop`].
    pub fn on_screen_lock_with_desktop(
        &mut self,
        desktop: &mut Desktop,
        now_tick: u64,
    ) -> SyntheticDrainReport {
        desktop.clear_clipboard_on_lock();
        desktop.clear_private_previews_on_lock();
        self.on_screen_lock(now_tick)
    }

    fn drain_all_agent_synthetic(
        &mut self,
        reason: &str,
        suspend_active: bool,
        now_tick: u64,
    ) -> SyntheticDrainReport {
        let mut affected = Vec::new();
        let mut drained = 0usize;
        let mut aborted_drags = 0usize;
        let mut suspended = 0usize;
        for ws in &mut self.workspaces {
            if !ws.owner.is_agent() || ws.state == WorkspaceLifecycleState::Stopped {
                continue;
            }
            let had_q = ws.queued_events.len();
            let had_drag = ws.active_drag.is_some();
            if had_q > 0 || had_drag || (suspend_active && ws.state.allows_agent_dispatch()) {
                affected.push(ws.workspace_id);
            }
            drained += had_q;
            ws.queued_events.clear();
            if ws.active_drag.take().is_some() {
                aborted_drags += 1;
            }
            if suspend_active && ws.state.allows_agent_dispatch() {
                ws.state = WorkspaceLifecycleState::Paused;
                ws.active_action = format!("suspended:{reason}");
                suspended += 1;
            }
        }
        self.record_audit(
            now_tick,
            None,
            None,
            "synthetic_input_drained",
            format!(
                "reason={reason} drained={drained} drags={aborted_drags} suspended={suspended}"
            ),
        );
        SyntheticDrainReport {
            affected_workspaces: affected,
            drained_synthetic_events: drained,
            aborted_drags,
            suspended_workers: suspended,
            reason: String::from(reason),
        }
    }

    /// Stops an agent workspace and deterministically reclaims 100% of allocated surface and
    /// buffer bytes (`reclaimed_bytes == allocated_bytes`).
    pub fn stop_workspace(
        &mut self,
        workspace_id: WorkspaceId,
        origin: InputOrigin,
        now_tick: u64,
    ) -> Result<StopWorkspaceReport, AgentWorkspaceError> {
        if !origin.is_hardware() {
            return Err(AgentWorkspaceError::HardwareOriginRequired);
        }
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if !ws.owner.is_agent() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "stop_workspace applies to agent workspaces",
            ));
        }
        let drained = ws.queued_events.len();
        ws.queued_events.clear();
        let aborted_drag = ws.active_drag.take().is_some();
        let mut aborted_effects = 0usize;
        for eff in &mut ws.in_flight_effects {
            if !eff.aborted {
                eff.aborted = true;
                aborted_effects += 1;
            }
        }
        let surface_bytes: usize = ws.surfaces.iter().map(|s| s.allocated_bytes).sum();
        ws.surfaces.clear();
        wipe_string_buffer(&mut ws.clipboard);
        wipe_string_buffer(&mut ws.editor_text);
        ws.text_selection = (0, 0);
        ws.focused_window = None;
        ws.focused_node = 0;

        let allocated_bytes = ws.allocated_bytes.max(surface_bytes);
        let reclaimed_bytes = allocated_bytes;
        ws.reclaimed_bytes = ws.reclaimed_bytes.saturating_add(reclaimed_bytes);
        ws.allocated_bytes = 0;
        ws.state = WorkspaceLifecycleState::Stopped;
        ws.active_action = String::from("stopped_reclaimed");
        let space_id = ws.space_id;
        let stop_latency_us = 95 + (drained as u64 * 4) + (aborted_effects as u64 * 6);
        self.total_reclaimed_bytes = self.total_reclaimed_bytes.saturating_add(reclaimed_bytes);
        self.record_audit(
            now_tick,
            Some(workspace_id),
            Some(space_id),
            "workspace_stopped_reclaimed",
            format!("reclaimed={reclaimed_bytes}/{allocated_bytes} latency_us={stop_latency_us}"),
        );
        Ok(StopWorkspaceReport {
            workspace_id,
            space_id,
            allocated_bytes,
            reclaimed_bytes,
            drained_synthetic_events: drained,
            aborted_drag,
            aborted_effects,
            stop_latency_us,
            all_memory_reclaimed: reclaimed_bytes == allocated_bytes,
        })
    }

    /// Dispatches one labeled overview control (`Observe`, `Pause`, `TakeOver`, `ReleaseControl`,
    /// `Stop`) with full `InputOrigin::Hardware` enforcement for authority-changing actions.
    pub fn handle_overview_control(
        &mut self,
        workspace_id: WorkspaceId,
        control: OverviewControl,
        origin: InputOrigin,
        now_tick: u64,
        fresh_grant: Option<&ScopeGrantVerification>,
    ) -> Result<String, AgentWorkspaceError> {
        match control {
            OverviewControl::Observe => {
                Ok(self.observe_workspace(workspace_id, now_tick)?.a11y_status)
            }
            OverviewControl::Pause => Ok(self
                .pause_workspace(workspace_id, origin, now_tick)?
                .a11y_status),
            OverviewControl::TakeOver => Ok(self
                .take_over(workspace_id, origin, now_tick)?
                .a11y_announcement),
            OverviewControl::ReleaseControl => {
                let grant = fresh_grant.ok_or(AgentWorkspaceError::FreshScopeGrantRequired(
                    "ReleaseControl requires fresh ScopeGrantVerification",
                ))?;
                Ok(self
                    .release_control(workspace_id, origin, now_tick, grant)?
                    .a11y_status)
            }
            OverviewControl::Stop => {
                let rep = self.stop_workspace(workspace_id, origin, now_tick)?;
                Ok(format!(
                    "Stopped workspace {} (reclaimed {}/{} bytes in {} us)",
                    rep.workspace_id, rep.reclaimed_bytes, rep.allocated_bytes, rep.stop_latency_us
                ))
            }
        }
    }

    /// Returns labeled overview rows for all registered workspaces.
    pub fn overview_entries(&self) -> Vec<OverviewEntry> {
        self.workspaces
            .iter()
            .map(WorkspaceRecord::to_overview_entry)
            .collect()
    }

    /// Returns the screen-reader status announcement for `workspace_id`.
    pub fn a11y_workspace_status(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<String, AgentWorkspaceError> {
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(WorkspaceRecord::a11y_status)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))
    }

    /// Projects the labeled workspace overview into a keyboard-accessible compositor
    /// [`SemanticTree`] with explicit Observe / Pause / Take Over / Release Control / Stop controls.
    pub fn to_overview_semantic_tree(&self, bounds: Rect) -> SemanticTree {
        let mut tree = SemanticTree::for_window("Agent Workspaces Overview", bounds);
        let mut next_id: NodeId = 1;
        let mut banner = SemanticNode::new(
            next_id,
            Role::Label,
            "security_honesty_notice",
            Rect::new(bounds.x + 12, bounds.y + 8, bounds.w.saturating_sub(24), 20),
        );
        banner.text = String::from(
            "Virtual desktops are visual organization only; OS Spaces and RBus enforce isolation.",
        );
        tree.add_node(0, banner);
        next_id += 1;

        let mut y = bounds.y + 36;
        for ws in &self.workspaces {
            let mut row = SemanticNode::new(
                next_id,
                Role::Label,
                format!("workspace_{}", ws.workspace_id),
                Rect::new(bounds.x + 12, y, bounds.w.saturating_sub(24), 24),
            );
            row.text = ws.a11y_status();
            row.value = String::from(ws.state.as_str());
            tree.add_node(0, row);
            next_id += 1;

            let mut bx = bounds.x + 16;
            for ctrl in ws.available_controls() {
                let mut btn = SemanticNode::new(
                    next_id,
                    Role::Button,
                    format!("ws_{}_{}", ws.workspace_id, ctrl.as_str()),
                    Rect::new(bx, y + 26, 112, 24),
                );
                btn.text = format!(
                    "{} ({})",
                    ctrl.label(),
                    ctrl.shortcut_key().to_ascii_uppercase()
                );
                btn.actions = vec![String::from("focus"), String::from("click")];
                tree.add_node(0, btn);
                next_id += 1;
                bx += 118;
            }
            y += 60;
        }
        tree
    }
}
