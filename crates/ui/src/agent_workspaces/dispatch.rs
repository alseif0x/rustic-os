// SPDX-License-Identifier: Apache-2.0
//! Agent synthetic input validation, surface-scoped virtual pointer confinement, semantic action
//! dispatch, and fail-closed cross-workspace / `ADR-0007` protections (`#254`).

use alloc::format;
use alloc::string::String;

use crate::input::InputOrigin;
use crate::semantic::WindowId;

use super::{
    ActiveSyntheticDrag, AgentDispatchOutcome, AgentSyntheticEvent, AgentWorkspaceError,
    AgentWorkspaceManager, EffectId, InFlightEffect, InputDispatchMode, MAX_IN_FLIGHT_EFFECTS,
    MAX_QUEUED_SYNTHETIC_EVENTS, MAX_WORKSPACE_CLIPBOARD_BYTES, QueuedSyntheticEvent, WorkspaceId,
    WorkspaceLifecycleState, detect_reserved_human_shortcut,
};

impl AgentWorkspaceManager {
    /// Enqueues a synthetic event into an agent workspace after strict fail-closed validation.
    pub fn enqueue_agent_input(
        &mut self,
        workspace_id: WorkspaceId,
        target_window: WindowId,
        event: AgentSyntheticEvent,
        tick: u64,
    ) -> Result<u64, AgentWorkspaceError> {
        self.validate_agent_target(workspace_id, target_window, &event, tick)?;
        let seq = self.next_event_seq;
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if ws.queued_events.len() >= MAX_QUEUED_SYNTHETIC_EVENTS {
            return Err(AgentWorkspaceError::QueueFull(workspace_id));
        }
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        ws.queued_events.push(QueuedSyntheticEvent {
            seq,
            target_window,
            event,
            enqueued_tick: tick,
        });
        Ok(seq)
    }

    /// Immediately validates and executes one agent synthetic event (semantic or virtual pointer).
    pub fn dispatch_agent_input(
        &mut self,
        workspace_id: WorkspaceId,
        target_window: WindowId,
        event: AgentSyntheticEvent,
        tick: u64,
    ) -> Result<AgentDispatchOutcome, AgentWorkspaceError> {
        self.validate_agent_target(workspace_id, target_window, &event, tick)?;
        self.execute_validated_agent_event(workspace_id, target_window, event, tick)
    }

    /// Processes the next queued synthetic event for `workspace_id`, re-validating every invariant
    /// at execution time so no stale queued event can bypass takeover, lock, revocation, or move.
    pub fn process_next_synthetic_event(
        &mut self,
        workspace_id: WorkspaceId,
        now_tick: u64,
    ) -> Result<Option<AgentDispatchOutcome>, AgentWorkspaceError> {
        let next = {
            let ws = self
                .workspaces
                .iter_mut()
                .find(|w| w.workspace_id == workspace_id)
                .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
            if ws.queued_events.is_empty() {
                return Ok(None);
            }
            ws.queued_events.remove(0)
        };
        self.validate_agent_target(workspace_id, next.target_window, &next.event, now_tick)?;
        self.execute_validated_agent_event(workspace_id, next.target_window, next.event, now_tick)
            .map(Some)
    }

    /// Explicitly refuses any cross-workspace clipboard access between distinct workspaces.
    pub fn attempt_cross_workspace_clipboard(
        &mut self,
        source_workspace: WorkspaceId,
        target_workspace: WorkspaceId,
        tick: u64,
    ) -> Result<&str, AgentWorkspaceError> {
        if source_workspace != target_workspace {
            self.record_audit(
                tick,
                Some(source_workspace),
                None,
                "cross_workspace_clipboard_denied",
                format!("{source_workspace} -> {target_workspace}"),
            );
            return Err(AgentWorkspaceError::CrossWorkspaceClipboardDenied {
                source_workspace,
                target_workspace,
            });
        }
        self.workspaces
            .iter()
            .find(|w| w.workspace_id == source_workspace)
            .map(|w| w.clipboard.as_str())
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(source_workspace))
    }

    /// Refuses any attempt by an agent workspace or synthetic origin to confirm an
    /// `ADR-0007` Trusted System Prompt.
    pub fn attempt_agent_trusted_prompt_confirm(
        &mut self,
        workspace_id: WorkspaceId,
        origin: InputOrigin,
        tick: u64,
    ) -> Result<(), AgentWorkspaceError> {
        let is_agent = self
            .workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .is_some_and(|w| w.owner.is_agent());
        if is_agent || !origin.is_hardware() {
            self.record_audit(
                tick,
                Some(workspace_id),
                None,
                "trusted_prompt_agent_denied",
                format!("origin={}", origin.as_str()),
            );
            return Err(AgentWorkspaceError::ProtectedPromptDenied);
        }
        Ok(())
    }

    /// Refuses any attempt by an agent workspace or synthetic origin to dismiss the lock screen.
    pub fn attempt_agent_lock_screen_dismiss(
        &mut self,
        workspace_id: WorkspaceId,
        origin: InputOrigin,
        tick: u64,
    ) -> Result<(), AgentWorkspaceError> {
        let is_agent = self
            .workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .is_some_and(|w| w.owner.is_agent());
        if is_agent || !origin.is_hardware() {
            self.record_audit(
                tick,
                Some(workspace_id),
                None,
                "lock_screen_agent_denied",
                format!("origin={}", origin.as_str()),
            );
            return Err(AgentWorkspaceError::LockScreenProtected);
        }
        self.screen_locked = false;
        Ok(())
    }

    fn validate_agent_target(
        &mut self,
        workspace_id: WorkspaceId,
        target_window: WindowId,
        event: &AgentSyntheticEvent,
        tick: u64,
    ) -> Result<(), AgentWorkspaceError> {
        if self.screen_locked {
            self.record_audit(
                tick,
                Some(workspace_id),
                None,
                "agent_input_denied_lock",
                format!("window={target_window} event={}", event.summary()),
            );
            return Err(AgentWorkspaceError::LockScreenProtected);
        }
        if self.trusted_prompt_active {
            self.record_audit(
                tick,
                Some(workspace_id),
                None,
                "agent_input_denied_trusted_prompt",
                format!("window={target_window} event={}", event.summary()),
            );
            return Err(AgentWorkspaceError::ProtectedPromptDenied);
        }
        if let AgentSyntheticEvent::VirtualKey {
            code, modifiers, ..
        } = event
            && let Some(shortcut) = detect_reserved_human_shortcut(*code, *modifiers)
        {
            self.record_audit(
                tick,
                Some(workspace_id),
                None,
                "agent_shortcut_denied",
                format!("shortcut={shortcut}"),
            );
            return Err(AgentWorkspaceError::ReservedShortcutProtected(shortcut));
        }

        let ws_meta = self
            .workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .map(|w| (w.owner, w.space_id, w.state, w.session_id))
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        if !ws_meta.0.is_agent() {
            return Err(AgentWorkspaceError::InvalidBinding(
                "agent input requires an agent-owned workspace",
            ));
        }
        if self.revoked_sessions.contains(&ws_meta.3)
            || ws_meta.2 == WorkspaceLifecycleState::SessionRevoked
        {
            return Err(AgentWorkspaceError::SessionRevoked(ws_meta.3));
        }
        if !ws_meta.2.allows_agent_dispatch() {
            return Err(AgentWorkspaceError::WorkspaceSuspended {
                workspace_id,
                state: ws_meta.2,
            });
        }
        if self
            .workspaces
            .iter()
            .any(|w| w.owner.is_human() && w.surfaces.iter().any(|s| s.window_id == target_window))
        {
            self.record_audit(
                tick,
                Some(workspace_id),
                Some(ws_meta.1),
                "human_focus_protected",
                format!("denied agent targeting human window {target_window}"),
            );
            return Err(AgentWorkspaceError::HumanFocusProtected { target_window });
        }

        let ws = self
            .workspaces
            .iter()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        let Some(surface) = ws.surfaces.iter().find(|s| s.window_id == target_window) else {
            self.record_audit(
                tick,
                Some(workspace_id),
                Some(ws_meta.1),
                "unauthorized_surface_denied",
                format!("window={target_window} not owned by workspace={workspace_id}"),
            );
            return Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
                workspace_id,
                target_window,
            });
        };

        if event.dispatch_mode() == InputDispatchMode::SurfaceScopedVirtualPointer {
            if !surface.authorized_for_virtual_pointer {
                return Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
                    workspace_id,
                    target_window,
                });
            }
            let pt = match *event {
                AgentSyntheticEvent::VirtualPointerMove { x, y }
                | AgentSyntheticEvent::VirtualPointerClick { x, y, .. }
                | AgentSyntheticEvent::VirtualDragStart { x, y, .. }
                | AgentSyntheticEvent::VirtualDragStep { x, y }
                | AgentSyntheticEvent::VirtualDragDrop { x, y } => Some((x, y)),
                _ => None,
            };
            if let Some((x, y)) = pt
                && !surface.bounds.contains_point(x, y)
            {
                self.record_audit(
                    tick,
                    Some(workspace_id),
                    Some(ws_meta.1),
                    "virtual_pointer_out_of_surface_bounds",
                    format!("window={target_window} point=({x},{y})"),
                );
                return Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
                    workspace_id,
                    target_window,
                });
            }
        }
        Ok(())
    }

    fn execute_validated_agent_event(
        &mut self,
        workspace_id: WorkspaceId,
        target_window: WindowId,
        event: AgentSyntheticEvent,
        tick: u64,
    ) -> Result<AgentDispatchOutcome, AgentWorkspaceError> {
        let mode = event.dispatch_mode();
        let next_effect_id = self.next_effect_id;
        let ws = self
            .workspaces
            .iter_mut()
            .find(|w| w.workspace_id == workspace_id)
            .ok_or(AgentWorkspaceError::WorkspaceNotFound(workspace_id))?;
        let surface_id = ws
            .surfaces
            .iter()
            .find(|s| s.window_id == target_window)
            .map(|s| s.surface_id)
            .ok_or(AgentWorkspaceError::UnauthorizedSurfaceTarget {
                workspace_id,
                target_window,
            })?;

        ws.dispatch_mode = mode;
        ws.focused_window = Some(target_window);
        let mut created_effect: Option<EffectId> = None;
        let executed_action = match event {
            AgentSyntheticEvent::SemanticAction {
                action,
                target_node,
                arg,
                target_resource,
            } => {
                ws.focused_node = target_node;
                ws.active_action = format!("semantic:{action}({arg})");
                if ws.in_flight_effects.len() < MAX_IN_FLIGHT_EFFECTS {
                    self.next_effect_id = self.next_effect_id.saturating_add(1);
                    ws.in_flight_effects.push(InFlightEffect {
                        effect_id: next_effect_id,
                        workspace_id,
                        target_window,
                        description: format!("{action}({arg})"),
                        target_resource,
                        dispatch_mode: mode,
                        started_tick: tick,
                        aborted: false,
                    });
                    created_effect = Some(next_effect_id);
                }
                format!("semantic:{action}")
            }
            AgentSyntheticEvent::VirtualPointerMove { x, y } => {
                ws.pointer_x = x;
                ws.pointer_y = y;
                ws.active_action = format!("vptr_move({x},{y})");
                String::from("virtual_pointer_move")
            }
            AgentSyntheticEvent::VirtualPointerClick { x, y, .. } => {
                ws.pointer_x = x;
                ws.pointer_y = y;
                ws.active_action = format!("vptr_click({x},{y})");
                if ws.in_flight_effects.len() < MAX_IN_FLIGHT_EFFECTS {
                    self.next_effect_id = self.next_effect_id.saturating_add(1);
                    ws.in_flight_effects.push(InFlightEffect {
                        effect_id: next_effect_id,
                        workspace_id,
                        target_window,
                        description: format!("virtual_click({x},{y})"),
                        target_resource: format!("window:{target_window}"),
                        dispatch_mode: mode,
                        started_tick: tick,
                        aborted: false,
                    });
                    created_effect = Some(next_effect_id);
                }
                String::from("virtual_pointer_click")
            }
            AgentSyntheticEvent::VirtualDragStart { x, y, payload } => {
                ws.pointer_x = x;
                ws.pointer_y = y;
                ws.active_drag = Some(ActiveSyntheticDrag {
                    surface_id,
                    window_id: target_window,
                    origin_x: x,
                    origin_y: y,
                    current_x: x,
                    current_y: y,
                    payload: payload.clone(),
                    started_tick: tick,
                });
                ws.active_action = format!("vptr_drag_start({payload})");
                if ws.in_flight_effects.len() < MAX_IN_FLIGHT_EFFECTS {
                    self.next_effect_id = self.next_effect_id.saturating_add(1);
                    ws.in_flight_effects.push(InFlightEffect {
                        effect_id: next_effect_id,
                        workspace_id,
                        target_window,
                        description: format!("virtual_drag({payload})"),
                        target_resource: format!("window:{target_window}"),
                        dispatch_mode: mode,
                        started_tick: tick,
                        aborted: false,
                    });
                    created_effect = Some(next_effect_id);
                }
                String::from("virtual_drag_start")
            }
            AgentSyntheticEvent::VirtualDragStep { x, y } => {
                ws.pointer_x = x;
                ws.pointer_y = y;
                if let Some(drag) = ws.active_drag.as_mut() {
                    drag.current_x = x;
                    drag.current_y = y;
                }
                ws.active_action = format!("vptr_drag_step({x},{y})");
                String::from("virtual_drag_step")
            }
            AgentSyntheticEvent::VirtualDragDrop { x, y } => {
                ws.pointer_x = x;
                ws.pointer_y = y;
                let _ = ws.active_drag.take();
                ws.active_action = format!("vptr_drag_drop({x},{y})");
                String::from("virtual_drag_drop")
            }
            AgentSyntheticEvent::VirtualKey { ch, code, .. } => {
                if let Some(c) = ch {
                    ws.editor_text.push(c);
                }
                ws.active_action = format!("vkey:{code}");
                String::from("virtual_key")
            }
            AgentSyntheticEvent::ClipboardWrite { text } => {
                ws.clipboard.clear();
                for ch in text.chars() {
                    if ws.clipboard.len() + ch.len_utf8() > MAX_WORKSPACE_CLIPBOARD_BYTES {
                        break;
                    }
                    ws.clipboard.push(ch);
                }
                ws.active_action = String::from("workspace_clipboard_write");
                String::from("clipboard_write")
            }
            AgentSyntheticEvent::ClipboardRead => {
                ws.active_action = String::from("workspace_clipboard_read");
                String::from("clipboard_read")
            }
        };

        let (frame_time_us, input_latency_us) = match mode {
            InputDispatchMode::SemanticActionDefault => (620, 140),
            InputDispatchMode::SurfaceScopedVirtualPointer => (1_480, 410),
        };
        ws.frame_time_us = frame_time_us;
        ws.input_latency_us = input_latency_us;
        let space_id = ws.space_id;
        Ok(AgentDispatchOutcome {
            workspace_id,
            target_window,
            space_id,
            dispatch_mode: mode,
            executed_action,
            frame_time_us,
            input_latency_us,
            effect_id: created_effect,
        })
    }
}
