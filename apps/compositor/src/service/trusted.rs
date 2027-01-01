// SPDX-License-Identifier: Apache-2.0
//! Compositor service IPC handlers for Phase F3b Trusted System Prompt (`opcodes 36..=38`)
//! and monotonic arming clock synchronization.

use crate::wire::{
    Reply, UI_STATUS_NO_VMO, decode_trusted_prompt_request, reply_trusted_prompt_dismissed,
    reply_trusted_prompt_poll, reply_trusted_prompt_shown, validate_vmo_range,
};

use super::{BlitSink, CompositorService};

impl<S: BlitSink> CompositorService<S> {
    pub(super) fn flush_pending_abs(&mut self) {
        if self.abs_ready {
            self.abs_ready = false;
            self.handle_input_event_deferred(rustic_ui::InputEvent::PointerMoveAbs {
                x_norm: self.abs_ready_x,
                y_norm: self.abs_ready_y,
            });
        }
    }

    pub(super) fn flush_pending_rel_xy(&mut self) {
        if self.rel_dx != 0 || self.rel_dy != 0 {
            let dx = core::mem::replace(&mut self.rel_dx, 0);
            let dy = core::mem::replace(&mut self.rel_dy, 0);
            self.handle_input_event_deferred(rustic_ui::InputEvent::PointerMoveRel { dx, dy });
        }
    }

    pub(super) fn flush_pending_wheel(&mut self) {
        if self.rel_wheel != 0 {
            let delta = core::mem::replace(&mut self.rel_wheel, 0);
            self.handle_input_event_deferred(rustic_ui::InputEvent::PointerScroll { delta });
        }
        if self.rel_hwheel != 0 {
            let delta = core::mem::replace(&mut self.rel_hwheel, 0);
            self.handle_input_event_deferred(rustic_ui::InputEvent::PointerScrollH { delta });
        }
    }

    /// Dispatches any coalesced pointer (`EV_ABS` / `EV_REL`) and wheel deltas accumulated across
    /// an input polling burst.
    pub fn flush_pending_rel(&mut self) {
        self.flush_pending_abs();
        self.flush_pending_rel_xy();
        self.flush_pending_wheel();
    }

    /// Synchronizes the compositor's live monotonic clock (`ms`) used for the 800 ms trusted
    /// prompt arming hold, floating notification toast expiration, and software typematic
    /// key-repeat. Returns `true` when desktop visuals require a redraw.
    pub fn sync_clock_ms(&mut self, now_ms: u64) -> bool {
        self.clock_ms = now_ms;
        let mut dirty = self.desktop.sync_clock_ms(now_ms);
        let repeat_outcomes = self.desktop.tick_key_repeat(now_ms);
        if !repeat_outcomes.is_empty() {
            self.apply_desktop_outcomes(repeat_outcomes, rustic_ui::InputOrigin::Hardware);
            dirty = true;
        }
        dirty
    }

    /// Advances the compositor's monotonic clock by `dt_ms` milliseconds (host tests / ticks).
    pub fn advance_clock_ms(&mut self, dt_ms: u64) -> bool {
        let next = self.clock_ms.saturating_add(dt_ms);
        self.sync_clock_ms(next)
    }

    /// Advances only M92 shell overlay animations (when wall clock drives trusted prompt arming).
    pub fn tick_m92_animations(&mut self, dt_ms: u32) -> bool {
        self.desktop.tick_m92_animations(dt_ms)
    }

    /// Enables or disables graceful-close hung-app tracking for live client windows.
    pub fn set_graceful_close_enabled(&mut self, enabled: bool) {
        self.desktop.set_graceful_close_enabled(enabled);
    }

    /// Returns `true` while any window has a pending graceful-close hung-app timeout armed.
    pub fn has_pending_hung_app_checks(&self) -> bool {
        self.desktop.pending_close_count() > 0
    }

    pub(super) fn handle_trusted_prompt_show(
        &mut self,
        in_offset: u64,
        in_len: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        let Some(buf) = vmo else {
            return Reply::error(UI_STATUS_NO_VMO);
        };
        let (start, len) = match validate_vmo_range(in_offset, in_len, buf.len()) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        let mut req = match decode_trusted_prompt_request(&buf[start..start + len]) {
            Ok(r) => r,
            Err(status) => return Reply::error(status),
        };
        if req.created_ms == 0 {
            req.created_ms = self.clock_ms;
        } else {
            self.clock_ms = self.clock_ms.max(req.created_ms);
        }
        let prompt_id = self.desktop.show_trusted_prompt(req);
        let created_ms = self.desktop.trusted_prompt_state().created_ms();
        self.render_and_blit();
        reply_trusted_prompt_shown(prompt_id, created_ms, self.blits)
    }

    pub(super) fn handle_trusted_prompt_poll(&mut self) -> Reply {
        let state = self.desktop.trusted_prompt_state();
        let active = state.is_active();
        let active_prompt_id = state.active().map_or(0, |r| r.prompt_id);
        let now_ms = self.clock_ms.max(state.now_ms());
        let armed = state.is_armed(now_ms);
        let remaining_ms = state.remaining_arming_ms(now_ms);
        let decision = self.desktop.poll_trusted_prompt_decision();
        reply_trusted_prompt_poll(active, active_prompt_id, armed, remaining_ms, decision)
    }

    pub(super) fn handle_trusted_prompt_dismiss(&mut self, prompt_id: u64) -> Reply {
        let filter = (prompt_id != 0).then_some(prompt_id);
        let active_id = self
            .desktop
            .trusted_prompt_state()
            .active()
            .map_or(0, |r| r.prompt_id);
        let dismissed = self.desktop.dismiss_trusted_prompt(filter);
        if dismissed {
            self.render_and_blit();
        }
        reply_trusted_prompt_dismissed(dismissed, if dismissed { active_id } else { 0 }, self.blits)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;
    use rustic_ui::{
        InputEvent, InputOrigin, MouseButton, Rect, Role, SemanticNode, TrustedPromptButton,
        TrustedPromptDecision, TrustedPromptKind, TrustedPromptRequest,
    };

    use crate::service::{CompositorService, HeadlessSink};
    use crate::wire::{
        EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC, EVENT_ORIGIN_FLAG_SYNTHETIC, ExtRequest, Request,
        TRUSTED_PROMPT_FLAG_ACTIVE, TRUSTED_PROMPT_FLAG_ARMED, TRUSTED_PROMPT_FLAG_HAS_DECISION,
        UI_STATUS_DENIED, UI_STATUS_OK, encode_action_payload, encode_scene,
        encode_trusted_prompt_request,
    };

    fn sample_prompt(id: u64, created_ms: u64) -> TrustedPromptRequest {
        TrustedPromptRequest {
            prompt_id: id,
            kind: TrustedPromptKind::Approval,
            title: String::from("Approve Network Egress"),
            actor: String::from("agent:coder#1"),
            action_summary: String::from("HTTPS POST to api.example.com:443"),
            detail_lines: vec![
                String::from("Destination: https://api.example.com/v1/upload"),
                String::from("WARNING: External network egress leaves local machine"),
            ],
            agent_reason: Some(String::from("Uploading patch summary for review")),
            digest_short: String::from("a1b2c3d4e5f6"),
            allow_label: String::from("Allow"),
            deny_label: String::from("Deny"),
            created_ms,
        }
    }

    #[test]
    fn trusted_prompt_ipc_blocks_screenshot_capture_and_propagates_input_origin() {
        let mut svc = CompositorService::new(1024, 768, HeadlessSink);
        let mut vmo = vec![0u8; 262_144];

        // Open a client window with a clickable button.
        vmo[..4].copy_from_slice(b"Test");
        let wid = svc
            .dispatch(
                Request::OpenWindow {
                    owner_pid: 42,
                    title_offset: 0,
                    title_len: 4,
                    bounds: Rect::new(40, 40, 320, 220),
                    flags: 0,
                },
                Some(&mut vmo),
            )
            .w1 as u32;
        let mut root = SemanticNode::new(0, Role::Window, "Test", Rect::new(0, 0, 316, 184));
        root.children = vec![1];
        let mut btn = SemanticNode::new(1, Role::Button, "Go", Rect::new(10, 10, 80, 28));
        btn.actions = vec![String::from("click")];
        let scene = encode_scene(&[root, btn], &[]).unwrap();
        vmo[..scene.len()].copy_from_slice(&scene);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: wid,
                    caller_pid: 42,
                    is_admin: false,
                    in_offset: 0,
                    in_len: scene.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );

        // 1. Hardware click vs synthetic ui.action propagate distinct origin flags via PollEvent.
        let act_bytes = encode_action_payload("click", "").unwrap();
        vmo[..act_bytes.len()].copy_from_slice(&act_bytes);
        assert_eq!(
            svc.dispatch(
                Request::DispatchAction {
                    window_id: wid,
                    node_id: 1,
                    in_offset: 0,
                    in_len: act_bytes.len() as u64,
                    admin_synthetic: false,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        let ev_syn = svc.dispatch(
            Request::PollEvent {
                window_id: wid,
                caller_pid: 42,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 4096,
            },
            Some(&mut vmo),
        );
        assert_eq!(ev_syn.status, UI_STATUS_OK);
        assert_eq!(ev_syn.w4, EVENT_ORIGIN_FLAG_SYNTHETIC);

        vmo[..act_bytes.len()].copy_from_slice(&act_bytes);
        assert_eq!(
            svc.dispatch(
                Request::DispatchAction {
                    window_id: wid,
                    node_id: 1,
                    in_offset: 0,
                    in_len: act_bytes.len() as u64,
                    admin_synthetic: true,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );
        let ev_adm = svc.dispatch(
            Request::PollEvent {
                window_id: wid,
                caller_pid: 42,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 4096,
            },
            Some(&mut vmo),
        );
        assert_eq!(
            ev_adm.w4,
            EVENT_ORIGIN_FLAG_SYNTHETIC | EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC
        );

        // 2. Show trusted prompt over IPC; screenshot, capture, and ui.action must be DENIED.
        svc.sync_clock_ms(1_000);
        let prompt_bytes = encode_trusted_prompt_request(&sample_prompt(7, 0)).unwrap();
        vmo[..prompt_bytes.len()].copy_from_slice(&prompt_bytes);
        let shown = svc.dispatch(
            Request::Ext(ExtRequest::TrustedPromptShow(0, prompt_bytes.len() as u64)),
            Some(&mut vmo),
        );
        assert_eq!((shown.status, shown.w1, shown.w2), (UI_STATUS_OK, 7, 1_000));
        // Still only 1 client window; trusted prompt is never listed as a window.
        assert_eq!(svc.desktop().list_windows().len(), 1);

        let shot_blocked = svc.dispatch(
            Request::Screenshot {
                out_offset: 65_536,
                out_cap: 196_608,
            },
            Some(&mut vmo),
        );
        assert_eq!(shot_blocked.status, UI_STATUS_DENIED);

        let cap_blocked = svc.dispatch(
            Request::Capture {
                window_id: wid,
                auth_rect: Rect::new(40, 40, 320, 220),
                req_rect: Rect::new(44, 80, 100, 60),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_blocked.status, UI_STATUS_DENIED);

        vmo[..act_bytes.len()].copy_from_slice(&act_bytes);
        let act_blocked = svc.dispatch(
            Request::DispatchAction {
                window_id: wid,
                node_id: 1,
                in_offset: 0,
                in_len: act_bytes.len() as u64,
                admin_synthetic: true,
            },
            Some(&mut vmo),
        );
        assert_eq!(act_blocked.status, UI_STATUS_DENIED);

        // 3. Poll while unarmed (t = 1799 ms), then arm at t = 1800 ms, reject synthetic, accept HW.
        svc.sync_clock_ms(1_799);
        let poll0 = svc.dispatch(Request::Ext(ExtRequest::TrustedPromptPoll), Some(&mut vmo));
        assert_eq!(
            poll0.w1 & TRUSTED_PROMPT_FLAG_ACTIVE,
            TRUSTED_PROMPT_FLAG_ACTIVE
        );
        assert_eq!(poll0.w1 & TRUSTED_PROMPT_FLAG_ARMED, 0);
        assert_eq!(poll0.w3, 1);

        svc.sync_clock_ms(1_800);
        let poll1 = svc.dispatch(Request::Ext(ExtRequest::TrustedPromptPoll), Some(&mut vmo));
        assert_eq!(
            poll1.w1 & TRUSTED_PROMPT_FLAG_ARMED,
            TRUSTED_PROMPT_FLAG_ARMED
        );
        assert_eq!(poll1.w3, 0);

        let allow_rect = svc
            .desktop()
            .trusted_prompt_button_rect(TrustedPromptButton::Allow)
            .unwrap();
        let cx = allow_rect.x + (allow_rect.w / 2) as i32;
        let cy = allow_rect.y + (allow_rect.h / 2) as i32;
        let cur = svc.desktop().pointer();
        svc.handle_input_event(InputEvent::PointerMoveRel {
            dx: cx - cur.x,
            dy: cy - cur.y,
        });
        // Synthetic click at Allow while armed is strictly ignored!
        svc.handle_input_event_with_origin(
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            },
            InputOrigin::Synthetic,
        );
        assert!(svc.desktop().has_trusted_prompt());

        // Hardware click approves and clears prompt!
        svc.handle_input_event_with_origin(
            InputEvent::PointerButton {
                button: MouseButton::Left,
                pressed: true,
            },
            InputOrigin::Hardware,
        );
        assert!(!svc.desktop().has_trusted_prompt());

        let poll_done = svc.dispatch(Request::Ext(ExtRequest::TrustedPromptPoll), Some(&mut vmo));
        assert_eq!(poll_done.w1 & TRUSTED_PROMPT_FLAG_ACTIVE, 0);
        assert_eq!(
            poll_done.w1 & TRUSTED_PROMPT_FLAG_HAS_DECISION,
            TRUSTED_PROMPT_FLAG_HAS_DECISION
        );
        assert_eq!(poll_done.w4, 7);
        assert_eq!(poll_done.w5, TrustedPromptDecision::Approved as u64);

        // 4. Screenshot and capture resume cleanly after prompt closes!
        let shot_ok = svc.dispatch(
            Request::Screenshot {
                out_offset: 65_536,
                out_cap: 196_608,
            },
            Some(&mut vmo),
        );
        assert_eq!(shot_ok.status, UI_STATUS_OK);
        let cap_ok = svc.dispatch(
            Request::Capture {
                window_id: wid,
                auth_rect: Rect::new(40, 40, 320, 220),
                req_rect: Rect::new(44, 80, 100, 60),
            },
            Some(&mut vmo),
        );
        assert_eq!(cap_ok.status, UI_STATUS_OK);
    }
}
