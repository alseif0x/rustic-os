// SPDX-License-Identifier: Apache-2.0
//! Compositor `ui.*` and human-in-the-loop `approval.*` broker unit tests.

use super::mock_fs::MockFs;
use super::tests_core::{ADMIN, AGENT, seeded_engine};
use super::*;
use crate::ui_client::{UiNode, UiSceneCmd};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, GrantIssuePayload, ResourceScope};

type MockUiEvent = (u32, String, String, crate::ui_client::UiInputOrigin, bool);

pub(super) struct MockUi {
    windows: Vec<crate::ui_client::UiWindowSummary>,
    trees: BTreeMap<u32, Vec<UiNode>>,
    events: BTreeMap<u32, Vec<MockUiEvent>>,
    launches: Vec<String>,
    clipboard: String,
    keymap_mode: u8,
    shell_cfg: crate::ui_client::UiShellConfig,
    shell_telemetry: crate::ui_client::UiShellTelemetry,
    shell_state: crate::ui_client::UiShellState,
    active_trusted_prompt: Option<(u64, u64)>,
    last_trusted_decision: Option<(u64, u8)>,
    next_trusted_prompt_id: u64,
    next_id: u32,
    blits: u64,
}

impl MockUi {
    pub(super) fn new() -> Self {
        Self {
            windows: Vec::new(),
            trees: BTreeMap::new(),
            events: BTreeMap::new(),
            launches: Vec::new(),
            clipboard: String::new(),
            keymap_mode: 0,
            shell_cfg: crate::ui_client::UiShellConfig::default(),
            shell_telemetry: crate::ui_client::UiShellTelemetry::default(),
            shell_state: crate::ui_client::UiShellState::default(),
            active_trusted_prompt: None,
            last_trusted_decision: None,
            next_trusted_prompt_id: 1,
            next_id: 1,
            blits: 1,
        }
    }
}

impl UiBackend for MockUi {
    fn info(&mut self) -> Result<crate::ui_client::UiInfo, UiCallError> {
        Ok(crate::ui_client::UiInfo {
            width: 1024,
            height: 768,
            physical_width: 1024,
            physical_height: 768,
            display_scale: 1,
            bpp: 32,
            gop: true,
            gpu_accel: false,
            virgl: false,
            vsync_hz: 60,
            ttf_enabled: true,
            atlas_entries: 64,
            atlas_misses: 64,
            atlas_hits: 512,
            windows: self.windows.len() as u64,
            blits: self.blits,
        })
    }

    fn list_windows(&mut self) -> Result<Vec<crate::ui_client::UiWindowSummary>, UiCallError> {
        Ok(self.windows.clone())
    }

    fn open_window(
        &mut self,
        owner_pid: u64,
        title: &str,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<u32, UiCallError> {
        let id = self.next_id;
        self.next_id += 1;
        for win in &mut self.windows {
            win.active = false;
        }
        self.windows.push(crate::ui_client::UiWindowSummary {
            id,
            owner_pid,
            title: String::from(title),
            x,
            y,
            w,
            h,
            active: true,
            visible: true,
        });
        self.blits += 1;
        Ok(id)
    }

    fn activate_window(&mut self, window_id: u32) -> Result<(), UiCallError> {
        if !self.windows.iter().any(|w| w.id == window_id) {
            return Err(UiCallError::new(RBusError::NotFound, "not_found"));
        }
        for win in &mut self.windows {
            win.active = win.id == window_id;
        }
        Ok(())
    }

    fn close_window(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
    ) -> Result<(), UiCallError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == window_id)
            .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
        if !is_admin && self.windows[pos].owner_pid != caller_pid {
            return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
        }
        self.windows.remove(pos);
        self.trees.remove(&window_id);
        self.events.remove(&window_id);
        Ok(())
    }

    fn set_scene(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        nodes: &[UiNode],
        _cmds: &[UiSceneCmd],
    ) -> Result<crate::ui_client::UiSceneResult, UiCallError> {
        let win = self
            .windows
            .iter()
            .find(|w| w.id == window_id)
            .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
        if !is_admin && win.owner_pid != caller_pid {
            return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
        }
        self.trees.insert(window_id, nodes.to_vec());
        self.blits += 1;
        Ok(crate::ui_client::UiSceneResult {
            replaced_chars: 0,
            blits: self.blits,
        })
    }

    fn get_tree(&mut self, window_id: u32) -> Result<Vec<UiNode>, UiCallError> {
        if !self.windows.iter().any(|w| w.id == window_id) {
            return Err(UiCallError::new(RBusError::NotFound, "not_found"));
        }
        Ok(self.trees.get(&window_id).cloned().unwrap_or_default())
    }

    fn dispatch_action(
        &mut self,
        window_id: u32,
        node_id: u32,
        action: &str,
        arg: &str,
    ) -> Result<u64, UiCallError> {
        self.dispatch_action_with_admin(window_id, node_id, action, arg, false)
    }

    fn dispatch_action_with_admin(
        &mut self,
        window_id: u32,
        node_id: u32,
        action: &str,
        arg: &str,
        is_admin: bool,
    ) -> Result<u64, UiCallError> {
        if self.active_trusted_prompt.is_some() {
            return Err(UiCallError::new(RBusError::Denied, "trusted_prompt_active"));
        }
        if !self.windows.iter().any(|w| w.id == window_id) {
            return Err(UiCallError::new(RBusError::NotFound, "not_found"));
        }
        let q = self.events.entry(window_id).or_default();
        q.push((
            node_id,
            String::from(action),
            String::from(arg),
            crate::ui_client::UiInputOrigin::Synthetic,
            is_admin,
        ));
        Ok(q.len() as u64)
    }

    fn poll_event(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
    ) -> Result<crate::ui_client::UiEvent, UiCallError> {
        let win = self
            .windows
            .iter()
            .find(|w| w.id == window_id)
            .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
        if !is_admin && win.owner_pid != caller_pid {
            return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
        }
        if let Some(q) = self.events.get_mut(&window_id)
            && !q.is_empty()
        {
            let (node_id, action, arg, origin, synthetic_admin) = q.remove(0);
            return Ok(crate::ui_client::UiEvent {
                has_event: true,
                node_id,
                action,
                arg,
                origin,
                synthetic_admin,
            });
        }
        Ok(crate::ui_client::UiEvent {
            has_event: false,
            node_id: 0,
            action: String::new(),
            arg: String::new(),
            origin: crate::ui_client::UiInputOrigin::Hardware,
            synthetic_admin: false,
        })
    }

    fn capture(
        &mut self,
        window_id: u32,
        auth_x: i32,
        auth_y: i32,
        auth_w: u32,
        auth_h: u32,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<crate::ui_client::UiCapture, UiCallError> {
        if self.active_trusted_prompt.is_some() {
            return Err(UiCallError::new(RBusError::Denied, "trusted_prompt_active"));
        }
        let win = self
            .windows
            .iter()
            .find(|win| win.id == window_id)
            .ok_or(UiCallError::new(RBusError::NotFound, "window_not_found"))?;
        if w == 0 || h == 0 {
            return Err(UiCallError::new(RBusError::Denied, "capture_out_of_bounds"));
        }
        let inside_win = auth_x >= win.x
            && auth_y >= win.y
            && auth_x + auth_w as i32 <= win.x + win.w as i32
            && auth_y + auth_h as i32 <= win.y + win.h as i32;
        let inside_auth = x >= auth_x
            && y >= auth_y
            && x + w as i32 <= auth_x + auth_w as i32
            && y + h as i32 <= auth_y + auth_h as i32;
        if !inside_win || !inside_auth {
            return Err(UiCallError::new(RBusError::Denied, "capture_unauthorized"));
        }
        Ok(crate::ui_client::UiCapture {
            width: w,
            height: h,
            hash: 0xABCD_1234,
            non_bg_pixels: 256,
            distinct_colors: 4,
        })
    }

    fn cursor(&mut self) -> Result<crate::ui_client::CursorInfo, UiCallError> {
        Ok(crate::ui_client::CursorInfo {
            x: 320,
            y: 240,
            left_down: true,
            visible: true,
            input_devices: 2,
            events_received: 17,
        })
    }

    fn resize_window(&mut self, window_id: u32, w: u32, h: u32) -> Result<(u32, u32), UiCallError> {
        let win = self
            .windows
            .iter_mut()
            .find(|win| win.id == window_id)
            .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
        win.w = w.clamp(160, 1024);
        win.h = h.clamp(100, 744);
        self.blits += 1;
        Ok((win.w, win.h))
    }

    fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
        if self.launches.is_empty() {
            Ok(None)
        } else {
            Ok(Some(self.launches.remove(0)))
        }
    }

    fn clipboard_set(&mut self, text: &str) -> Result<u64, UiCallError> {
        self.clipboard = String::from(text);
        Ok(self.clipboard.len() as u64)
    }

    fn clipboard_get(&mut self) -> Result<String, UiCallError> {
        Ok(self.clipboard.clone())
    }

    fn present_surface(
        &mut self,
        window_id: u32,
        caller_pid: u64,
        is_admin: bool,
        width: u32,
        height: u32,
        stride_pixels: u32,
        _scale: u32,
        argb_bytes: &[u8],
    ) -> Result<u64, UiCallError> {
        let win = self
            .windows
            .iter()
            .find(|w| w.id == window_id)
            .ok_or(UiCallError::new(RBusError::NotFound, "not_found"))?;
        if !is_admin && win.owner_pid != caller_pid {
            return Err(UiCallError::new(RBusError::Denied, "unauthorized"));
        }
        let stride = if stride_pixels == 0 {
            width
        } else {
            stride_pixels
        };
        let needed = (stride as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or(UiCallError::new(RBusError::TooLarge, "bounds"))?;
        if width == 0 || height == 0 || stride < width || argb_bytes.len() < needed {
            return Err(UiCallError::new(RBusError::Invalid, "invalid"));
        }
        self.blits += 1;
        Ok(self.blits)
    }

    fn screenshot(&mut self) -> Result<(u32, u32, Vec<u8>), UiCallError> {
        if self.active_trusted_prompt.is_some() {
            return Err(UiCallError::new(RBusError::Denied, "trusted_prompt_active"));
        }
        Ok((640, 400, b"\x89PNG\r\n\x1a\nmock-png".to_vec()))
    }

    fn set_display_mode(
        &mut self,
        width: u32,
        height: u32,
    ) -> Result<(u32, u32, u64), UiCallError> {
        self.blits += 1;
        Ok((width, height, self.blits))
    }

    fn set_scale(&mut self, scale_pct: Option<u16>) -> Result<(u16, u64), UiCallError> {
        self.blits += 1;
        Ok((scale_pct.unwrap_or(100), self.blits))
    }

    fn keymap(&mut self, layout: Option<&str>) -> Result<String, UiCallError> {
        match layout {
            Some("us") => {
                self.keymap_mode = 0;
                Ok(String::from("us"))
            }
            Some("es") => {
                self.keymap_mode = 1;
                Ok(String::from("es"))
            }
            None => Ok(String::from(if self.keymap_mode == 1 {
                "es"
            } else {
                "us"
            })),
            Some(_) => Err(UiCallError::new(RBusError::Invalid, "invalid_keymap")),
        }
    }

    fn get_shell_config(&mut self) -> Result<crate::ui_client::UiShellConfig, UiCallError> {
        Ok(self.shell_cfg)
    }

    fn set_shell_config(
        &mut self,
        packed: u64,
    ) -> Result<crate::ui_client::UiShellConfig, UiCallError> {
        self.shell_cfg = self.shell_cfg.apply_patch(packed)?;
        self.blits += 1;
        Ok(self.shell_cfg)
    }

    fn set_shell_telemetry(&mut self, packed: u64) -> Result<(), UiCallError> {
        self.shell_telemetry = crate::ui_client::UiShellTelemetry::unpack_u64(packed)?;
        Ok(())
    }

    fn shell_control(
        &mut self,
        sub_op: u64,
        arg1: u64,
        arg2: u64,
    ) -> Result<crate::ui_client::UiShellState, UiCallError> {
        self.shell_state = self.shell_state.apply_control(sub_op, arg1, arg2)?;
        self.blits += 1;
        Ok(self.shell_state)
    }

    fn trusted_prompt_show(
        &mut self,
        req: &crate::ui_client::UiTrustedPromptRequest,
    ) -> Result<crate::ui_client::UiTrustedPromptShown, UiCallError> {
        let _ = crate::ui_client::encode_trusted_prompt_payload(req)?;
        let id = if req.prompt_id == 0 {
            let assigned = self.next_trusted_prompt_id;
            self.next_trusted_prompt_id = assigned.saturating_add(1).max(1);
            assigned
        } else {
            self.next_trusted_prompt_id = self.next_trusted_prompt_id.max(req.prompt_id + 1);
            req.prompt_id
        };
        self.active_trusted_prompt = Some((id, req.created_ms));
        self.last_trusted_decision = None;
        self.blits += 1;
        Ok(crate::ui_client::UiTrustedPromptShown {
            prompt_id: id,
            created_ms: req.created_ms,
            blits: self.blits,
        })
    }

    fn trusted_prompt_poll(
        &mut self,
    ) -> Result<crate::ui_client::UiTrustedPromptPoll, UiCallError> {
        let (active, active_prompt_id) = match self.active_trusted_prompt {
            Some((id, _)) => (true, id),
            None => (false, 0),
        };
        let (has_decision, decision_prompt_id, decision_code) =
            match self.last_trusted_decision.take() {
                Some((id, code)) => (true, id, code),
                None => (false, 0, 0),
            };
        Ok(crate::ui_client::UiTrustedPromptPoll {
            active,
            active_prompt_id,
            armed: false,
            remaining_arming_ms: if active {
                crate::ui_client::TRUSTED_PROMPT_ARMING_DELAY_MS
            } else {
                0
            },
            has_decision,
            decision_prompt_id,
            decision_code,
        })
    }

    fn trusted_prompt_dismiss(
        &mut self,
        prompt_id: u64,
    ) -> Result<crate::ui_client::UiTrustedPromptDismissed, UiCallError> {
        let Some((active_id, _)) = self.active_trusted_prompt else {
            return Ok(crate::ui_client::UiTrustedPromptDismissed {
                dismissed: false,
                prompt_id: 0,
                blits: self.blits,
            });
        };
        if prompt_id != 0 && prompt_id != active_id {
            return Ok(crate::ui_client::UiTrustedPromptDismissed {
                dismissed: false,
                prompt_id: 0,
                blits: self.blits,
            });
        }
        self.active_trusted_prompt = None;
        self.last_trusted_decision = Some((active_id, 3));
        self.blits += 1;
        Ok(crate::ui_client::UiTrustedPromptDismissed {
            dismissed: true,
            prompt_id: active_id,
            blits: self.blits,
        })
    }
}

#[test]
fn ui_service_enforces_authority_owner_isolation_and_capture_denials() {
    const OTHER_TAB: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 19),
        is_admin: false,
    };

    let mut engine = seeded_engine();

    // Unattached UI backend returns Unsupported + ui_unavailable.
    let info_req = CallRequest {
        service: String::from("ui"),
        action: String::from("info"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let unattached = engine.handle_call(ADMIN, &info_req, 10);
    assert_eq!(unattached.status, Err(RBusError::Unsupported));
    assert_eq!(
        unattached.payload.get("error").and_then(Value::as_str),
        Some("ui_unavailable")
    );

    engine.attach_ui(Box::new(MockUi::new()));

    // Non-admin without service:ui grant is denied.
    assert_eq!(
        engine.handle_call(AGENT, &info_req, 11).status,
        Err(RBusError::Denied)
    );

    // Grant AGENT and OTHER_TAB scoped service:ui authority.
    for subj in [AGENT.subject, OTHER_TAB.subject] {
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: subj,
                    scope: ResourceScope::service("ui").unwrap(),
                    actions: ActionMask::READ
                        | ActionMask::CREATE
                        | ActionMask::WRITE
                        | ActionMask::DELETE,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(5000),
                    snapshot_name: None,
                },
                12,
            )
            .unwrap();
    }

    let info_ok = engine.handle_call(AGENT, &info_req, 13);
    assert_eq!(info_ok.status, Ok(()));
    assert_eq!(
        info_ok.payload.get("gop").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        info_ok.payload.get("width").and_then(Value::as_u64),
        Some(1024)
    );

    let cursor_req = CallRequest {
        service: String::from("ui"),
        action: String::from("cursor"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let cursor_ok = engine.handle_call(AGENT, &cursor_req, 13);
    assert_eq!(cursor_ok.status, Ok(()));
    assert_eq!(
        cursor_ok.payload.get("x").and_then(Value::as_u64),
        Some(320)
    );
    assert_eq!(
        cursor_ok.payload.get("y").and_then(Value::as_u64),
        Some(240)
    );
    assert_eq!(
        cursor_ok.payload.get("left_down").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        cursor_ok.payload.get("visible").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        cursor_ok
            .payload
            .get("input_devices")
            .and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        cursor_ok
            .payload
            .get("events_received")
            .and_then(Value::as_u64),
        Some(17)
    );

    // AGENT opens window 1 -> owner_pid bound to AGENT.subject.pid.
    let open_req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from("Tab 1"))),
            (String::from("x"), Value::U64(20)),
            (String::from("y"), Value::U64(20)),
            (String::from("w"), Value::U64(300)),
            (String::from("h"), Value::U64(200)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let open_resp = engine.handle_call(AGENT, &open_req, 14);
    assert_eq!(open_resp.status, Ok(()));
    assert_eq!(
        open_resp.payload.get("window_id").and_then(Value::as_u64),
        Some(1)
    );

    // Cross-owner tab cannot set_scene, poll_event, or close AGENT's window.
    let scene_req = CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(1)),
            (
                String::from("nodes"),
                Value::List(vec![Value::Map(vec![
                    (String::from("id"), Value::U64(1)),
                    (String::from("role"), Value::Str(String::from("button"))),
                    (String::from("name"), Value::Str(String::from("Go"))),
                    (String::from("x"), Value::U64(8)),
                    (String::from("y"), Value::U64(8)),
                    (String::from("w"), Value::U64(60)),
                    (String::from("h"), Value::U64(24)),
                ])]),
            ),
            (
                String::from("cmds"),
                Value::List(vec![Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("text"))),
                    (String::from("x"), Value::U64(10)),
                    (String::from("y"), Value::U64(10)),
                    (String::from("color"), Value::U64(0xFF00_0000)),
                    (String::from("text"), Value::Str(String::from("Hola"))),
                ])]),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(OTHER_TAB, &scene_req, 15).status,
        Err(RBusError::Denied)
    );
    let poll_req = CallRequest {
        service: String::from("ui"),
        action: String::from("poll_event"),
        resource: String::from("service:ui"),
        args: vec![(String::from("window_id"), Value::U64(1))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(OTHER_TAB, &poll_req, 16).status,
        Err(RBusError::Denied)
    );

    // Gate G4: ui.present_surface enforces owner isolation and advances compositor blits.
    let present_req = CallRequest {
        service: String::from("ui"),
        action: String::from("present_surface"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(1)),
            (String::from("width"), Value::U64(2)),
            (String::from("height"), Value::U64(2)),
            (String::from("argb"), Value::Bytes(vec![0xFF; 16])),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(OTHER_TAB, &present_req, 16).status,
        Err(RBusError::Denied)
    );
    let present_ok = engine.handle_call(AGENT, &present_req, 16);
    assert_eq!(present_ok.status, Ok(()));
    assert_eq!(present_ok.payload.get("width"), Some(&Value::U64(2)));
    assert_eq!(present_ok.payload.get("height"), Some(&Value::U64(2)));
    assert!(
        present_ok
            .payload
            .get("blits")
            .and_then(Value::as_u64)
            .is_some_and(|b| b >= 1)
    );
    let close_req = CallRequest {
        service: String::from("ui"),
        action: String::from("close"),
        resource: String::from("service:ui"),
        args: vec![(String::from("window_id"), Value::U64(1))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(OTHER_TAB, &close_req, 17).status,
        Err(RBusError::Denied)
    );

    // Owner sets scene, dispatches action, polls event cleanly.
    let scene_ok = engine.handle_call(AGENT, &scene_req, 18);
    assert_eq!(scene_ok.status, Ok(()));
    assert_eq!(
        scene_ok
            .payload
            .get("replaced_chars")
            .and_then(Value::as_u64),
        Some(0)
    );

    let action_req = CallRequest {
        service: String::from("ui"),
        action: String::from("action"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(1)),
            (String::from("node_id"), Value::U64(1)),
            (String::from("action"), Value::Str(String::from("click"))),
            (String::from("arg"), Value::Str(String::new())),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &action_req, 19).status, Ok(()));

    let polled = engine.handle_call(AGENT, &poll_req, 20);
    assert_eq!(polled.status, Ok(()));
    assert_eq!(
        polled.payload.get("has_event").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        polled.payload.get("node_id").and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        polled.payload.get("action").and_then(Value::as_str),
        Some("click")
    );

    // Authorized capture succeeds; unauthorized & OOB captures return exact Str payload!
    let cap_ok_req = CallRequest {
        service: String::from("ui"),
        action: String::from("capture"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(1)),
            (String::from("auth_x"), Value::U64(20)),
            (String::from("auth_y"), Value::U64(20)),
            (String::from("auth_w"), Value::U64(300)),
            (String::from("auth_h"), Value::U64(200)),
            (String::from("x"), Value::U64(24)),
            (String::from("y"), Value::U64(24)),
            (String::from("w"), Value::U64(100)),
            (String::from("h"), Value::U64(80)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let cap_ok = engine.handle_call(ADMIN, &cap_ok_req, 21);
    assert_eq!(cap_ok.status, Ok(()));
    assert_eq!(
        cap_ok.payload.get("non_bg_pixels").and_then(Value::as_u64),
        Some(256)
    );

    let cap_unauth_req = CallRequest {
        service: String::from("ui"),
        action: String::from("capture"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(1)),
            (String::from("auth_x"), Value::U64(20)),
            (String::from("auth_y"), Value::U64(20)),
            (String::from("auth_w"), Value::U64(100)),
            (String::from("auth_h"), Value::U64(100)),
            (String::from("x"), Value::U64(20)),
            (String::from("y"), Value::U64(20)),
            (String::from("w"), Value::U64(200)),
            (String::from("h"), Value::U64(100)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let cap_unauth = engine.handle_call(ADMIN, &cap_unauth_req, 22);
    assert_eq!(cap_unauth.status, Err(RBusError::Denied));
    assert_eq!(
        cap_unauth.payload,
        Value::Str(String::from("capture_unauthorized"))
    );

    let cap_oob_req = CallRequest {
        service: String::from("ui"),
        action: String::from("capture"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(1)),
            (String::from("auth_x"), Value::U64(20)),
            (String::from("auth_y"), Value::U64(20)),
            (String::from("auth_w"), Value::U64(300)),
            (String::from("auth_h"), Value::U64(200)),
            (String::from("x"), Value::U64(20)),
            (String::from("y"), Value::U64(20)),
            (String::from("w"), Value::U64(0)),
            (String::from("h"), Value::U64(80)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let cap_oob = engine.handle_call(ADMIN, &cap_oob_req, 23);
    assert_eq!(cap_oob.status, Err(RBusError::Denied));
    assert_eq!(
        cap_oob.payload,
        Value::Str(String::from("capture_out_of_bounds"))
    );

    // Owner closes window cleanly.
    assert_eq!(engine.handle_call(AGENT, &close_req, 24).status, Ok(()));
}

#[test]
fn ui_resize_and_admin_only_poll_launch() {
    let mut engine = seeded_engine();
    let mut mock_ui = MockUi::new();
    mock_ui.launches.push(String::from("files"));
    mock_ui.launches.push(String::from("browser"));
    engine.attach_ui(Box::new(mock_ui));

    // Grant AGENT R|W|C|D on service:ui (no ADMIN).
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("ui").unwrap(),
                actions: ActionMask::READ
                    | ActionMask::WRITE
                    | ActionMask::CREATE
                    | ActionMask::DELETE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            10,
        )
        .unwrap();

    // Open a window and resize it via ui.resize (ActionMask::WRITE).
    let open_req = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from("ResizeMe"))),
            (String::from("x"), Value::U64(40)),
            (String::from("y"), Value::U64(40)),
            (String::from("w"), Value::U64(300)),
            (String::from("h"), Value::U64(200)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let open_resp = engine.handle_call(AGENT, &open_req, 11);
    assert_eq!(open_resp.status, Ok(()));
    let wid = open_resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap();

    let resize_req = CallRequest {
        service: String::from("ui"),
        action: String::from("resize"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(wid)),
            (String::from("w"), Value::U64(480)),
            (String::from("h"), Value::U64(320)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resize_resp = engine.handle_call(AGENT, &resize_req, 12);
    assert_eq!(resize_resp.status, Ok(()));
    assert_eq!(
        resize_resp.payload.get("w").and_then(Value::as_u64),
        Some(480)
    );
    assert_eq!(
        resize_resp.payload.get("h").and_then(Value::as_u64),
        Some(320)
    );

    // Non-admin caller without ADMIN is denied ui.poll_launch!
    let poll_launch_req = CallRequest {
        service: String::from("ui"),
        action: String::from("poll_launch"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &poll_launch_req, 13).status,
        Err(RBusError::Denied)
    );

    // Even if a non-admin subject holds an ADMIN bit grant, poll_launch stays admin-only.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("ui").unwrap(),
                actions: ActionMask::ADMIN,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            14,
        )
        .unwrap();
    assert_eq!(
        engine.handle_call(AGENT, &poll_launch_req, 15).status,
        Err(RBusError::Denied)
    );

    // Admin caller drains launch queue in FIFO order, then sees has_launch=false.
    let p1 = engine.handle_call(ADMIN, &poll_launch_req, 16);
    assert_eq!(p1.status, Ok(()));
    assert_eq!(
        p1.payload.get("has_launch").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(p1.payload.get("app").and_then(Value::as_str), Some("files"));

    let p2 = engine.handle_call(ADMIN, &poll_launch_req, 17);
    assert_eq!(p2.status, Ok(()));
    assert_eq!(
        p2.payload.get("has_launch").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        p2.payload.get("app").and_then(Value::as_str),
        Some("browser")
    );

    let p3 = engine.handle_call(ADMIN, &poll_launch_req, 18);
    assert_eq!(p3.status, Ok(()));
    assert_eq!(
        p3.payload.get("has_launch").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(p3.payload.get("app").and_then(Value::as_str), Some(""));
}

#[test]
fn live_confirmation_required_approval_queue_enforces_single_use_admin_only_and_deny() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/alpha/doc.txt", b"initial\n");
    let mut engine = BrokerEngine::new(fs);

    // Issue grant with `ConfirmationPolicy::Required`.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::Required,
                expires_tick: Some(5000),
                snapshot_name: None,
            },
            10,
        )
        .unwrap();

    let write_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from("/work/alpha/doc.txt"),
        args: vec![
            (
                String::from("path"),
                Value::Str(String::from("/work/alpha/doc.txt")),
            ),
            (
                String::from("content"),
                Value::Str(String::from("approved-write\n")),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };

    // 1. First unconfirmed call queues pending approval_id=1 and returns ConfirmationRequired.
    let r1 = engine.handle_call(AGENT, &write_req, 11);
    assert_eq!(r1.status, Err(RBusError::ConfirmationRequired));
    let approval_id = r1
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(approval_id, 1);

    // Retrying before approval deduplicates to the exact same pending ticket id=1.
    let r1_dup = engine.handle_call(AGENT, &write_req, 12);
    assert_eq!(r1_dup.status, Err(RBusError::ConfirmationRequired));
    assert_eq!(
        r1_dup.payload.get("approval_id").and_then(Value::as_u64),
        Some(1)
    );

    // 2. Non-admin agent CANNOT self-approve!
    let self_approve = CallRequest {
        service: String::from("approval"),
        action: String::from("approve"),
        resource: String::from("service:approval"),
        args: vec![(String::from("id"), Value::U64(approval_id))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(
        engine.handle_call(AGENT, &self_approve, 13).status,
        Err(RBusError::Denied)
    );

    // 3. Human admin inspects `approval.list` and approves ticket #1.
    let list_req = CallRequest {
        service: String::from("approval"),
        action: String::from("list"),
        resource: String::from("service:approval"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let listed = engine.handle_call(ADMIN, &list_req, 14);
    assert_eq!(listed.status, Ok(()));
    let entries = listed
        .payload
        .get("entries")
        .and_then(Value::as_list)
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].get("state").and_then(Value::as_str),
        Some("pending")
    );

    let approve_resp = engine.handle_call(ADMIN, &self_approve, 15);
    assert_eq!(approve_resp.status, Ok(()));
    assert_eq!(
        approve_resp.payload.get("state").and_then(Value::as_str),
        Some("approved")
    );

    // 4. Agent retry now succeeds ONCE and consumes ticket #1!
    let r2 = engine.handle_call(AGENT, &write_req, 16);
    assert_eq!(r2.status, Ok(()));
    assert_eq!(
        engine.fs().files.get("/work/alpha/doc.txt").unwrap(),
        b"approved-write\n"
    );

    // 5. Replay is blocked again (single-use ticket consumed) -> queues ticket #2!
    let r3 = engine.handle_call(AGENT, &write_req, 17);
    assert_eq!(r3.status, Err(RBusError::ConfirmationRequired));
    let id2 = r3
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(id2, 2);

    // 6. Admin denies ticket #2 -> stays denied and retry never runs.
    let deny_req = CallRequest {
        service: String::from("approval"),
        action: String::from("deny"),
        resource: String::from("service:approval"),
        args: vec![(String::from("id"), Value::U64(id2))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let denied = engine.handle_call(ADMIN, &deny_req, 18);
    assert_eq!(denied.status, Ok(()));
    assert_eq!(
        denied.payload.get("state").and_then(Value::as_str),
        Some("denied")
    );
    assert_eq!(
        engine.handle_call(AGENT, &write_req, 19).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn ui_open_accepts_optional_flags_and_set_scene_accepts_v5_commands() {
    use alloc::rc::Rc;
    use core::cell::RefCell;

    struct FlagTrackingUi {
        inner: MockUi,
        opened_flags: Rc<RefCell<Vec<u8>>>,
        last_cmds: Rc<RefCell<Vec<UiSceneCmd>>>,
    }

    impl UiBackend for FlagTrackingUi {
        fn info(&mut self) -> Result<crate::ui_client::UiInfo, UiCallError> {
            self.inner.info()
        }
        fn list_windows(&mut self) -> Result<Vec<crate::ui_client::UiWindowSummary>, UiCallError> {
            self.inner.list_windows()
        }
        fn open_window(
            &mut self,
            owner_pid: u64,
            title: &str,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<u32, UiCallError> {
            self.inner.open_window(owner_pid, title, x, y, w, h)
        }
        fn open_window_with_flags(
            &mut self,
            owner_pid: u64,
            title: &str,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
            flags: u8,
        ) -> Result<u32, UiCallError> {
            self.opened_flags.borrow_mut().push(flags);
            self.inner.open_window(owner_pid, title, x, y, w, h)
        }
        fn activate_window(&mut self, window_id: u32) -> Result<(), UiCallError> {
            self.inner.activate_window(window_id)
        }
        fn close_window(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
        ) -> Result<(), UiCallError> {
            self.inner.close_window(window_id, caller_pid, is_admin)
        }
        fn set_scene(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
            nodes: &[UiNode],
            cmds: &[UiSceneCmd],
        ) -> Result<crate::ui_client::UiSceneResult, UiCallError> {
            *self.last_cmds.borrow_mut() = cmds.to_vec();
            self.inner
                .set_scene(window_id, caller_pid, is_admin, nodes, cmds)
        }
        fn get_tree(&mut self, window_id: u32) -> Result<Vec<UiNode>, UiCallError> {
            self.inner.get_tree(window_id)
        }
        fn dispatch_action(
            &mut self,
            window_id: u32,
            node_id: u32,
            action: &str,
            arg: &str,
        ) -> Result<u64, UiCallError> {
            self.inner.dispatch_action(window_id, node_id, action, arg)
        }
        fn poll_event(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
        ) -> Result<crate::ui_client::UiEvent, UiCallError> {
            self.inner.poll_event(window_id, caller_pid, is_admin)
        }
        fn capture(
            &mut self,
            window_id: u32,
            auth_x: i32,
            auth_y: i32,
            auth_w: u32,
            auth_h: u32,
            x: i32,
            y: i32,
            w: u32,
            h: u32,
        ) -> Result<crate::ui_client::UiCapture, UiCallError> {
            self.inner
                .capture(window_id, auth_x, auth_y, auth_w, auth_h, x, y, w, h)
        }
        fn cursor(&mut self) -> Result<crate::ui_client::CursorInfo, UiCallError> {
            self.inner.cursor()
        }
        fn resize_window(
            &mut self,
            window_id: u32,
            w: u32,
            h: u32,
        ) -> Result<(u32, u32), UiCallError> {
            self.inner.resize_window(window_id, w, h)
        }
        fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
            self.inner.poll_launch()
        }
        fn clipboard_set(&mut self, text: &str) -> Result<u64, UiCallError> {
            self.inner.clipboard_set(text)
        }
        fn clipboard_get(&mut self) -> Result<String, UiCallError> {
            self.inner.clipboard_get()
        }
        fn present_surface(
            &mut self,
            window_id: u32,
            caller_pid: u64,
            is_admin: bool,
            width: u32,
            height: u32,
            stride_pixels: u32,
            scale: u32,
            argb_bytes: &[u8],
        ) -> Result<u64, UiCallError> {
            self.inner.present_surface(
                window_id,
                caller_pid,
                is_admin,
                width,
                height,
                stride_pixels,
                scale,
                argb_bytes,
            )
        }
        fn keymap(&mut self, layout: Option<&str>) -> Result<String, UiCallError> {
            self.inner.keymap(layout)
        }
    }

    let opened_flags = Rc::new(RefCell::new(Vec::new()));
    let last_cmds = Rc::new(RefCell::new(Vec::new()));
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(FlagTrackingUi {
        inner: MockUi::new(),
        opened_flags: Rc::clone(&opened_flags),
        last_cmds: Rc::clone(&last_cmds),
    }));

    // Opening with valid flags forwards flags to UiBackend::open_window_with_flags.
    let open_flags = CallRequest {
        service: String::from("ui"),
        action: String::from("open"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("title"), Value::Str(String::from("Overlay"))),
            (String::from("x"), Value::U64(0)),
            (String::from("y"), Value::U64(0)),
            (String::from("w"), Value::U64(400)),
            (String::from("h"), Value::U64(300)),
            (String::from("flags"), Value::U64(0b0000_1101)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = engine.handle_call(ADMIN, &open_flags, 10);
    assert_eq!(resp.status, Ok(()));
    assert_eq!(*opened_flags.borrow(), vec![0b0000_1101]);
    let wid = resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Out-of-range flags (> 255) is rejected with Invalid.
    let mut bad_flags = open_flags;
    bad_flags.args[5] = (String::from("flags"), Value::U64(256));
    assert_eq!(
        engine.handle_call(ADMIN, &bad_flags, 11).status,
        Err(RBusError::Invalid)
    );

    // Submitting v5 scene commands succeeds and delivers parsed UiSceneCmd values.
    let v5_scene = CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            (String::from("window_id"), Value::U64(wid)),
            (String::from("nodes"), Value::List(Vec::new())),
            (
                String::from("cmds"),
                Value::List(vec![
                    Value::Map(vec![
                        (
                            String::from("kind"),
                            Value::Str(String::from("rounded_rect")),
                        ),
                        (String::from("x"), Value::U64(8)),
                        (String::from("y"), Value::U64(8)),
                        (String::from("w"), Value::U64(100)),
                        (String::from("h"), Value::U64(40)),
                        (String::from("radius"), Value::U64(6)),
                        (String::from("color"), Value::U64(0xFF22_3344)),
                    ]),
                    Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from("text_px"))),
                        (String::from("x"), Value::U64(16)),
                        (String::from("y"), Value::U64(18)),
                        (String::from("px_size"), Value::U64(15)),
                        (String::from("weight"), Value::Str(String::from("medium"))),
                        (String::from("family"), Value::Str(String::from("sans"))),
                        (String::from("color"), Value::U64(0xFFFF_FFFF)),
                        (String::from("text"), Value::Str(String::from("Aurora"))),
                    ]),
                ]),
            ),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    assert_eq!(engine.handle_call(ADMIN, &v5_scene, 12).status, Ok(()));
    assert_eq!(last_cmds.borrow().len(), 2);

    // Thorough parse_ui_cmd rejection checks for invalid v5 fields.
    let mk = |entries: &[(&str, Value)]| {
        Value::Map(
            entries
                .iter()
                .map(|(k, v)| (String::from(*k), v.clone()))
                .collect(),
        )
    };
    let (s, u) = (|v: &str| Value::Str(String::from(v)), Value::U64);
    assert!(
        ui_ops::parse_ui_cmd(&mk(&[
            ("kind", s("gradient")),
            ("x", u(0)),
            ("y", u(0)),
            ("w", u(10)),
            ("h", u(10)),
            ("dir", s("radial")),
            ("c0", u(0)),
            ("c1", u(0)),
        ]))
        .is_err()
    );
    assert!(
        ui_ops::parse_ui_cmd(&mk(&[
            ("kind", s("text_px")),
            ("x", u(0)),
            ("y", u(0)),
            ("weight", s("black")),
            ("color", u(0)),
            ("text", s("x")),
        ]))
        .is_err()
    );
    assert!(
        ui_ops::parse_ui_cmd(&mk(&[
            ("kind", s("text_px")),
            ("x", u(0)),
            ("y", u(0)),
            ("family", u(2)),
            ("color", u(0)),
            ("text", s("x")),
        ]))
        .is_err()
    );
    assert!(
        ui_ops::parse_ui_cmd(&mk(&[
            ("kind", s("rounded_rect")),
            ("x", u(0)),
            ("y", u(0)),
            ("w", u(10)),
            ("h", u(10)),
            ("color", u(0)),
        ]))
        .is_err()
    );
}

#[test]
fn ui_info_hidpi_fields_and_shell_config_theme_pack_roundtrip() {
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(MockUi::new()));
    let ui_call = |action: &str, args: Vec<(String, Value)>| CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };

    let info = engine.handle_call(ADMIN, &ui_call("info", Vec::new()), 1);
    assert_eq!(info.status, Ok(()));
    assert_eq!(info.payload.get("physical_width"), Some(&Value::U64(1024)));
    assert_eq!(info.payload.get("physical_height"), Some(&Value::U64(768)));
    assert_eq!(info.payload.get("display_scale"), Some(&Value::U64(1)));

    let get0 = engine.handle_call(ADMIN, &ui_call("shell_config", Vec::new()), 2);
    assert_eq!(get0.status, Ok(()));
    assert_eq!(
        get0.payload.get("theme_pack").and_then(Value::as_str),
        Some("obsidian")
    );

    for pack in ["tokyo-night", "catppuccin", "nord", "alabaster", "obsidian"] {
        let req = ui_call(
            "set_shell_config",
            vec![(String::from("theme_pack"), Value::Str(String::from(pack)))],
        );
        let set = engine.handle_call(ADMIN, &req, 3);
        assert_eq!(set.status, Ok(()));
        assert_eq!(
            set.payload.get("theme_pack").and_then(Value::as_str),
            Some(pack)
        );
    }
    let bad = ui_call(
        "set_shell_config",
        vec![(String::from("theme_pack"), Value::Str(String::from("neon")))],
    );
    assert_eq!(
        engine.handle_call(ADMIN, &bad, 4).status,
        Err(RBusError::Invalid)
    );
}

#[path = "tests_ui_m92.rs"]
mod m92;
