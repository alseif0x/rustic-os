// SPDX-License-Identifier: Apache-2.0
//! Host broker unit tests for Bloque A lifecycle, disconnect cleanup, session wipe,
//! `ui.perf`, `ui.poll_event` wait_ticks validation, `scene_bin` single-encode, and
//! `sys.launch_app` URL forwarding.

use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, GrantIssuePayload, RBusError,
    ResourceScope, SubjectId, Value,
};

use super::mock_fs::MockFs;
use super::{BOOT_GEN, BrokerEngine, CallerContext};
use crate::app_firewall::AppEgressMode;
use crate::ui_client::{
    CMD_POP_CLIP, CursorInfo, SHELL_CTRL_QUERY_PERF, SHELL_CTRL_WIPE_SESSION, UiBackend,
    UiCallError, UiCapture, UiEvent, UiInfo, UiInputOrigin, UiNode, UiSceneCmd, UiSceneResult,
    UiShellState, UiWindowSummary,
};

const ADMIN: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 1),
    is_admin: true,
};

fn app_caller(pid: u64) -> CallerContext {
    CallerContext {
        subject: SubjectId::new(BOOT_GEN, pid),
        is_admin: false,
    }
}

fn call_req(service: &str, action: &str, resource: &str, args: Vec<(&str, Value)>) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args: args
            .into_iter()
            .map(|(k, v)| (String::from(k), v))
            .collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[derive(Default)]
struct LifecycleUiState {
    windows: Vec<UiWindowSummary>,
    closed_ids: Vec<u32>,
    shell_ops: Vec<(u64, u64, u64)>,
    perf_words: Option<(u64, u64)>,
    encoded_calls: usize,
    raw_cmd_calls: usize,
}

struct LifecycleSpyUi {
    state: Rc<RefCell<LifecycleUiState>>,
}

impl LifecycleSpyUi {
    fn new(state: Rc<RefCell<LifecycleUiState>>) -> Self {
        Self { state }
    }
}

type R<T> = Result<T, UiCallError>;

impl UiBackend for LifecycleSpyUi {
    fn info(&mut self) -> R<UiInfo> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn list_windows(&mut self) -> R<Vec<UiWindowSummary>> {
        Ok(self.state.borrow().windows.clone())
    }
    fn open_window(
        &mut self,
        owner_pid: u64,
        title: &str,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> R<u32> {
        let mut st = self.state.borrow_mut();
        let id = (st.windows.len() as u32) + 1;
        st.windows.push(UiWindowSummary {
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
        Ok(id)
    }
    fn activate_window(&mut self, _: u32) -> R<()> {
        Ok(())
    }
    fn close_window(&mut self, window_id: u32, _: u64, _: bool) -> R<()> {
        let mut st = self.state.borrow_mut();
        st.closed_ids.push(window_id);
        st.windows.retain(|w| w.id != window_id);
        Ok(())
    }
    fn set_scene(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: &[UiNode],
        _: &[UiSceneCmd],
    ) -> R<UiSceneResult> {
        Ok(UiSceneResult {
            replaced_chars: 0,
            blits: 1,
        })
    }
    fn set_scene_raw_cmds(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: &[UiNode],
        _: &[u8],
    ) -> R<UiSceneResult> {
        self.state.borrow_mut().raw_cmd_calls += 1;
        Ok(UiSceneResult {
            replaced_chars: 0,
            blits: 1,
        })
    }
    fn set_scene_encoded(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: &[UiNode],
        _: &[u8],
        encoded: &[u8],
    ) -> R<UiSceneResult> {
        assert!(encoded.len() >= 8);
        self.state.borrow_mut().encoded_calls += 1;
        Ok(UiSceneResult {
            replaced_chars: 0,
            blits: 2,
        })
    }
    fn get_tree(&mut self, _: u32) -> R<Vec<UiNode>> {
        Ok(Vec::new())
    }
    fn dispatch_action(&mut self, _: u32, _: u32, _: &str, _: &str) -> R<u64> {
        Ok(0)
    }
    fn poll_event(&mut self, _: u32, _: u64, _: bool) -> R<UiEvent> {
        Ok(UiEvent {
            has_event: false,
            node_id: 0,
            action: String::new(),
            arg: String::new(),
            origin: UiInputOrigin::Hardware,
            synthetic_admin: false,
        })
    }
    fn capture(
        &mut self,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
    ) -> R<UiCapture> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn cursor(&mut self) -> R<CursorInfo> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn resize_window(&mut self, _: u32, w: u32, h: u32) -> R<(u32, u32)> {
        Ok((w, h))
    }
    fn poll_launch(&mut self) -> R<Option<String>> {
        Ok(None)
    }
    fn clipboard_set(&mut self, _: &str) -> R<u64> {
        Ok(0)
    }
    fn clipboard_get(&mut self) -> R<String> {
        Ok(String::new())
    }
    fn present_surface(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
    ) -> R<u64> {
        Ok(1)
    }
    fn keymap(&mut self, _: Option<&str>) -> R<String> {
        Ok(String::from("us"))
    }
    fn shell_control(&mut self, sub_op: u64, arg1: u64, arg2: u64) -> R<UiShellState> {
        self.state.borrow_mut().shell_ops.push((sub_op, arg1, arg2));
        UiShellState::default().apply_control(sub_op, arg1, arg2)
    }
    fn shell_control_raw(&mut self, sub_op: u64, arg1: u64, arg2: u64) -> R<(u64, u64)> {
        self.state.borrow_mut().shell_ops.push((sub_op, arg1, arg2));
        if sub_op == SHELL_CTRL_QUERY_PERF {
            return self
                .state
                .borrow()
                .perf_words
                .ok_or_else(|| UiCallError::new(RBusError::Invalid, "invalid_shell_control"));
        }
        let st = UiShellState::default().apply_control(sub_op, arg1, arg2)?;
        Ok((st.pack(), 0))
    }
}

#[test]
fn client_disconnected_clears_app_firewall_grants_and_windows() {
    let ui_state = Rc::new(RefCell::new(LifecycleUiState::default()));
    let mut engine = BrokerEngine::new(MockFs::new());
    engine.attach_ui(Box::new(LifecycleSpyUi::new(Rc::clone(&ui_state))));

    let app = app_caller(88);
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: app.subject,
                scope: ResourceScope::Service(String::from("ui")),
                actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: None,
                snapshot_name: None,
            },
            1,
        )
        .unwrap();
    engine.app_firewall.bind_pid_role(88, "browser").unwrap();
    engine
        .app_firewall
        .set_pid_policy(88, AppEgressMode::AllowWeb)
        .unwrap();

    let open = engine.handle_call(
        app,
        &call_req(
            "ui",
            "open",
            "service:ui",
            vec![
                ("title", Value::Str(String::from("Tab"))),
                ("x", Value::U64(10)),
                ("y", Value::U64(10)),
                ("w", Value::U64(400)),
                ("h", Value::U64(300)),
            ],
        ),
        2,
    );
    assert_eq!(open.status, Ok(()));
    assert_eq!(ui_state.borrow().windows.len(), 1);
    assert!(engine.app_firewall.pid_policy(88).is_some());
    assert!(
        engine
            .app_firewall
            .snapshot()
            .iter()
            .any(|s| s.target == "88")
    );

    engine.client_disconnected(app.subject);

    assert!(engine.app_firewall.pid_policy(88).is_none());
    assert!(
        !engine
            .app_firewall
            .snapshot()
            .iter()
            .any(|s| s.target == "88")
    );
    assert!(ui_state.borrow().windows.is_empty());
    assert_eq!(ui_state.borrow().closed_ids, vec![1]);
    // Revoked grants deny any further calls by that PID.
    let after = engine.handle_call(app, &call_req("ui", "windows", "service:ui", vec![]), 3);
    assert_eq!(after.status, Err(RBusError::Revoked));
}

#[test]
fn session_lock_and_logout_wipe_compositor_and_lock_trust_center_and_vault() {
    let ui_state = Rc::new(RefCell::new(LifecycleUiState::default()));
    let mut engine = BrokerEngine::new(MockFs::new());
    engine.attach_ui(Box::new(LifecycleSpyUi::new(Rc::clone(&ui_state))));

    // Unlock password manager account and enable private mode before lock/logout.
    let unlock = engine.handle_call(
        ADMIN,
        &call_req(
            "sys",
            "cred_vault_op",
            "service:sys",
            vec![
                ("op", Value::Str(String::from("unlock"))),
                ("account", Value::Str(String::from("joe"))),
                ("passphrase", Value::Str(String::from("SecretPass#2026"))),
            ],
        ),
        1,
    );
    assert_eq!(unlock.status, Ok(()));
    assert_eq!(
        engine
            .sys
            .identity
            .vault
            .password_manager
            .unlocked_account_count(),
        1
    );

    let lock_resp = engine.handle_call(
        ADMIN,
        &call_req("session", "lock", "service:session", vec![]),
        2,
    );
    assert_eq!(lock_resp.status, Ok(()));
    assert!(
        ui_state
            .borrow()
            .shell_ops
            .contains(&(SHELL_CTRL_WIPE_SESSION, 0, 0))
    );
    assert_eq!(
        engine
            .sys
            .identity
            .vault
            .password_manager
            .unlocked_account_count(),
        0
    );

    // Re-unlock, then test `session.logout` performs the exact same security wipe + Trust Center lock.
    ui_state.borrow_mut().shell_ops.clear();
    let _ = engine.handle_call(
        ADMIN,
        &call_req(
            "sys",
            "cred_vault_op",
            "service:sys",
            vec![
                ("op", Value::Str(String::from("unlock"))),
                ("account", Value::Str(String::from("joe"))),
                ("passphrase", Value::Str(String::from("SecretPass#2026"))),
            ],
        ),
        3,
    );
    assert_eq!(
        engine
            .sys
            .identity
            .vault
            .password_manager
            .unlocked_account_count(),
        1
    );
    engine.trust_center.private_mode.enabled = true;
    let logout_resp = engine.handle_call(
        ADMIN,
        &call_req("session", "logout", "service:session", vec![]),
        4,
    );
    assert_eq!(logout_resp.status, Ok(()));
    assert!(
        ui_state
            .borrow()
            .shell_ops
            .contains(&(SHELL_CTRL_WIPE_SESSION, 0, 0))
    );
    assert_eq!(
        engine
            .sys
            .identity
            .vault
            .password_manager
            .unlocked_account_count(),
        0
    );
    assert!(!engine.trust_center.private_mode.enabled);
}

#[test]
fn ui_perf_decodes_packed_words_and_degrades_gracefully_on_old_clients() {
    let ui_state = Rc::new(RefCell::new(LifecycleUiState::default()));
    let mut engine = BrokerEngine::new(MockFs::new());
    engine.attach_ui(Box::new(LifecycleSpyUi::new(Rc::clone(&ui_state))));

    // Old compositor returning Invalid -> graceful zeroed fallback.
    let fallback = engine.handle_call(ADMIN, &call_req("ui", "perf", "service:ui", vec![]), 1);
    assert_eq!(fallback.status, Ok(()));
    assert_eq!(fallback.payload.get("avg_frame_us"), Some(&Value::U64(0)));
    assert_eq!(
        fallback.payload.get("simd").and_then(Value::as_str),
        Some("scalar")
    );

    // Live compositor returning packed words: avg=1420us, last=980us, frames=512, dirty=14%, avx2=2.
    let w1 = 1420u64 | (980u64 << 32);
    let w2 = 512u64 | (14u64 << 32) | (2u64 << 40);
    ui_state.borrow_mut().perf_words = Some((w1, w2));
    let live = engine.handle_call(ADMIN, &call_req("ui", "perf", "service:ui", vec![]), 2);
    assert_eq!(live.status, Ok(()));
    assert_eq!(live.payload.get("avg_frame_us"), Some(&Value::U64(1420)));
    assert_eq!(live.payload.get("last_frame_us"), Some(&Value::U64(980)));
    assert_eq!(live.payload.get("frames_rendered"), Some(&Value::U64(512)));
    assert_eq!(live.payload.get("last_dirty_pct"), Some(&Value::U64(14)));
    assert_eq!(
        live.payload.get("simd").and_then(Value::as_str),
        Some("avx2")
    );
}

#[test]
fn scene_bin_encodes_once_and_poll_event_validates_wait_ticks_and_launch_url() {
    let ui_state = Rc::new(RefCell::new(LifecycleUiState::default()));
    let mut engine = BrokerEngine::new(MockFs::new());
    engine.attach_ui(Box::new(LifecycleSpyUi::new(Rc::clone(&ui_state))));

    let mut bin = Vec::new();
    bin.extend_from_slice(&1u32.to_le_bytes());
    bin.push(CMD_POP_CLIP);
    let set_resp = engine.handle_call(
        ADMIN,
        &call_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                ("window_id", Value::U64(1)),
                ("nodes", Value::List(Vec::new())),
                ("scene_bin", Value::Bytes(bin)),
            ],
        ),
        1,
    );
    assert_eq!(set_resp.status, Ok(()));
    assert_eq!(ui_state.borrow().encoded_calls, 1);
    assert_eq!(ui_state.borrow().raw_cmd_calls, 0);

    // `ui.poll_event` accepts optional `wait_ticks` in `0..=20` and rejects `> 20`.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![("window_id", Value::U64(1)), ("wait_ticks", Value::U64(10))],
                ),
                2,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![("window_id", Value::U64(1)), ("wait_ticks", Value::U64(21))],
                ),
                3,
            )
            .status,
        Err(RBusError::Invalid)
    );

    // `sys.launch_app` forwards valid https/http URLs for firefox & browser, rejects control chars.
    let ff = engine.handle_call(
        ADMIN,
        &call_req(
            "sys",
            "launch_app",
            "service:sys",
            vec![
                ("app", Value::Str(String::from("firefox"))),
                ("url", Value::Str(String::from("https://rusticos.dev/docs"))),
            ],
        ),
        4,
    );
    assert_eq!(ff.status, Ok(()));
    assert_eq!(
        ff.payload.get("app").and_then(Value::as_str),
        Some("firefox:https://rusticos.dev/docs")
    );
    let bad = engine.handle_call(
        ADMIN,
        &call_req(
            "sys",
            "launch_app",
            "service:sys",
            vec![
                ("app", Value::Str(String::from("firefox"))),
                (
                    "url",
                    Value::Str(format!("https://bad\n{}", "a".repeat(10))),
                ),
            ],
        ),
        5,
    );
    assert_eq!(bad.status, Ok(()));
    assert_eq!(
        bad.payload.get("app").and_then(Value::as_str),
        Some("firefox")
    );
}
