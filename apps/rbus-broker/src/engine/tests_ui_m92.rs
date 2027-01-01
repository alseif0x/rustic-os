// SPDX-License-Identifier: Apache-2.0
//! Host broker unit tests for M92 `ui.set_telemetry`, `ui.shell_overlay`, and `ui.tiling`.

use super::super::tests_core::{ADMIN, AGENT, seeded_engine};
use super::MockUi;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, GrantIssuePayload, RBusError,
    ResourceScope, Value,
};

fn ui_req(action: &str, args: Vec<(&str, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args: args
            .into_iter()
            .map(|(k, v)| (String::from(k), v))
            .collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[test]
fn ui_m92_telemetry_overlay_tiling_actions_validation_and_authority() {
    let mut engine = seeded_engine();

    // Unattached compositor backend returns Unsupported + ui_unavailable for all three actions.
    for action in ["set_telemetry", "shell_overlay", "tiling"] {
        let resp = engine.handle_call(ADMIN, &ui_req(action, Vec::new()), 1);
        assert_eq!(resp.status, Err(RBusError::Unsupported));
        assert_eq!(
            resp.payload.get("error").and_then(Value::as_str),
            Some("ui_unavailable")
        );
    }

    engine.attach_ui(Box::new(MockUi::new()));

    // 1. `ui.set_telemetry`: partial updates merge onto broker state, invalid values fail cleanly.
    let t1 = engine.handle_call(
        ADMIN,
        &ui_req(
            "set_telemetry",
            alloc::vec![
                ("cpu", Value::U64(42)),
                ("ram", Value::U64(68)),
                ("pending_approvals", Value::U64(3)),
                ("fps", Value::U64(60)),
                ("power_profile", Value::Str(String::from("performance"))),
                ("ssh_active", Value::Bool(true)),
                ("cow_healthy", Value::Bool(true)),
                ("net_online", Value::Bool(true)),
                ("bt_enabled", Value::Bool(false)),
            ],
        ),
        2,
    );
    assert_eq!(t1.status, Ok(()));
    assert_eq!(t1.payload.get("cpu").and_then(Value::as_u64), Some(42));
    assert_eq!(t1.payload.get("ram").and_then(Value::as_u64), Some(68));
    assert_eq!(
        t1.payload.get("pending_approvals").and_then(Value::as_u64),
        Some(3)
    );
    assert_eq!(
        t1.payload.get("power_profile").and_then(Value::as_str),
        Some("performance")
    );
    assert_eq!(
        t1.payload.get("ssh_active").and_then(Value::as_bool),
        Some(true)
    );

    // Partial update preserves previously set fields.
    let t2 = engine.handle_call(
        ADMIN,
        &ui_req("set_telemetry", alloc::vec![("cpu", Value::U64(19))]),
        3,
    );
    assert_eq!(t2.status, Ok(()));
    assert_eq!(t2.payload.get("cpu").and_then(Value::as_u64), Some(19));
    assert_eq!(t2.payload.get("ram").and_then(Value::as_u64), Some(68));
    assert_eq!(
        t2.payload.get("ssh_active").and_then(Value::as_bool),
        Some(true)
    );

    // Reject out-of-range telemetry arguments without mutating state.
    for bad in [
        alloc::vec![("cpu", Value::U64(101))],
        alloc::vec![("ram", Value::U64(101))],
        alloc::vec![("fps", Value::U64(300))],
        alloc::vec![("power_profile", Value::Str(String::from("turbo")))],
        alloc::vec![("ssh_active", Value::U64(1))],
    ] {
        assert_eq!(
            engine
                .handle_call(ADMIN, &ui_req("set_telemetry", bad), 4)
                .status,
            Err(RBusError::Invalid)
        );
    }
    assert_eq!(engine.shell_telemetry.cpu_pct, 19);

    // 2. `ui.shell_overlay`: query, open drawer + tab, tab-only preserves overlay, toggles, invalid.
    let ov0 = engine.handle_call(ADMIN, &ui_req("shell_overlay", Vec::new()), 5);
    assert_eq!(ov0.status, Ok(()));
    assert_eq!(
        (
            ov0.payload.get("overlay").and_then(Value::as_str),
            ov0.payload.get("tab").and_then(Value::as_str),
            ov0.payload.get("tiling").and_then(Value::as_bool),
            ov0.payload.get("perf_hud").and_then(Value::as_bool),
            ov0.payload.get("dnd").and_then(Value::as_bool),
            ov0.payload.get("reduced_motion").and_then(Value::as_bool),
        ),
        (
            Some("none"),
            Some("performance"),
            Some(false),
            Some(false),
            Some(false),
            Some(false),
        )
    );

    let ov1 = engine.handle_call(
        ADMIN,
        &ui_req(
            "shell_overlay",
            alloc::vec![
                ("overlay", Value::Str(String::from("drawer"))),
                ("tab", Value::Str(String::from("ai_cow"))),
                ("perf_hud", Value::Bool(true)),
                ("dnd", Value::Bool(true)),
                ("reduced_motion", Value::Bool(true)),
            ],
        ),
        6,
    );
    assert_eq!(ov1.status, Ok(()));
    assert_eq!(
        (
            ov1.payload.get("overlay").and_then(Value::as_str),
            ov1.payload.get("tab").and_then(Value::as_str),
            ov1.payload.get("perf_hud").and_then(Value::as_bool),
            ov1.payload.get("dnd").and_then(Value::as_bool),
            ov1.payload.get("reduced_motion").and_then(Value::as_bool),
        ),
        (
            Some("drawer"),
            Some("ai_cow"),
            Some(true),
            Some(true),
            Some(true),
        )
    );

    // Tab-only update preserves active overlay ("drawer").
    let ov2 = engine.handle_call(
        ADMIN,
        &ui_req(
            "shell_overlay",
            alloc::vec![("tab", Value::Str(String::from("notifications")))],
        ),
        7,
    );
    assert_eq!(ov2.status, Ok(()));
    assert_eq!(
        (
            ov2.payload.get("overlay").and_then(Value::as_str),
            ov2.payload.get("tab").and_then(Value::as_str),
        ),
        (Some("drawer"), Some("notifications"))
    );

    for bad in [
        alloc::vec![("overlay", Value::Str(String::from("hud")))],
        alloc::vec![("tab", Value::Str(String::from("unknown")))],
        alloc::vec![("perf_hud", Value::Str(String::from("yes")))],
    ] {
        assert_eq!(
            engine
                .handle_call(ADMIN, &ui_req("shell_overlay", bad), 8)
                .status,
            Err(RBusError::Invalid)
        );
    }

    // 3. `ui.tiling`: query, on, toggle -> off, toggle -> on, off, invalid mode.
    let tile0 = engine.handle_call(ADMIN, &ui_req("tiling", Vec::new()), 9);
    assert_eq!(tile0.status, Ok(()));
    assert_eq!(
        tile0.payload.get("tiling").and_then(Value::as_bool),
        Some(false)
    );

    let tile_on = engine.handle_call(
        ADMIN,
        &ui_req(
            "tiling",
            alloc::vec![("mode", Value::Str(String::from("on")))],
        ),
        10,
    );
    assert_eq!(tile_on.status, Ok(()));
    assert_eq!(
        tile_on.payload.get("tiling").and_then(Value::as_bool),
        Some(true)
    );

    let tile_tog = engine.handle_call(
        ADMIN,
        &ui_req(
            "tiling",
            alloc::vec![("mode", Value::Str(String::from("toggle")))],
        ),
        11,
    );
    assert_eq!(tile_tog.status, Ok(()));
    assert_eq!(
        tile_tog.payload.get("tiling").and_then(Value::as_bool),
        Some(false)
    );

    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &ui_req(
                    "tiling",
                    alloc::vec![("mode", Value::Str(String::from("grid")))]
                ),
                12
            )
            .status,
        Err(RBusError::Invalid)
    );

    // 4. Authority enforcement: only administrators control the shell.
    for action in ["set_telemetry", "shell_overlay", "tiling"] {
        assert_eq!(
            engine
                .handle_call(AGENT, &ui_req(action, Vec::new()), 13)
                .status,
            Err(RBusError::Denied)
        );
    }
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("ui").unwrap(),
                actions: ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(1000),
                snapshot_name: None,
            },
            14,
        )
        .unwrap();
    // WRITE covers the caller's own windows, never the shell around everybody's.
    let query = ui_req("shell_overlay", Vec::new());
    let before = engine.handle_call(ADMIN, &query, 15).payload;
    let was_silent = before.get("dnd").and_then(Value::as_bool).unwrap();
    for (action, arg) in [
        ("shell_overlay", ("dnd", Value::Bool(!was_silent))),
        ("set_telemetry", ("pending_approvals", Value::U64(0))),
        ("tiling", ("mode", Value::Str(String::from("on")))),
    ] {
        let refused = engine.handle_call(AGENT, &ui_req(action, alloc::vec![arg]), 15);
        assert_eq!(refused.status, Err(RBusError::Denied), "{action}");
    }
    // Even a non-admin holding a service:ui ADMIN grant (e.g. Settings) cannot drive shell telemetry/overlay/tiling.
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("ui").unwrap(),
                actions: ActionMask::ADMIN,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(1000),
                snapshot_name: None,
            },
            15,
        )
        .unwrap();
    for (action, arg) in [
        ("shell_overlay", ("dnd", Value::Bool(!was_silent))),
        ("set_telemetry", ("pending_approvals", Value::U64(0))),
        ("tiling", ("mode", Value::Str(String::from("on")))),
    ] {
        let refused = engine.handle_call(AGENT, &ui_req(action, alloc::vec![arg]), 16);
        assert_eq!(refused.status, Err(RBusError::Denied), "{action}");
        assert_eq!(
            refused.payload.get("error").and_then(Value::as_str),
            Some("admin_required"),
            "{action}"
        );
    }
    assert_eq!(engine.handle_call(ADMIN, &query, 17).payload, before);
}

#[test]
fn ui_shell_config_actions_partial_updates_authority_and_validation() {
    let req = |action: &str, args: &[(&str, &str)]| CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args: args
            .iter()
            .map(|(k, v)| (String::from(*k), Value::Str(String::from(*v))))
            .collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };

    let mut engine = seeded_engine();
    assert_eq!(
        engine
            .handle_call(ADMIN, &req("shell_config", &[]), 1)
            .status,
        Err(RBusError::Unsupported)
    );

    engine.attach_ui(Box::new(MockUi::new()));

    // Default query returns all default shell preset names.
    let get0 = engine.handle_call(ADMIN, &req("shell_config", &[]), 2);
    assert_eq!(get0.status, Ok(()));
    assert_eq!(
        (
            get0.payload.get("accent").and_then(Value::as_str),
            get0.payload.get("wallpaper").and_then(Value::as_str),
            get0.payload.get("layout").and_then(Value::as_str),
            get0.payload.get("topbar").and_then(Value::as_str),
            get0.payload.get("controls").and_then(Value::as_str),
        ),
        (
            Some("azure"),
            Some("fjord"),
            Some("dock"),
            Some("adaptive"),
            Some("right"),
        )
    );

    // Partial update 1: accent + layout; other fields remain at defaults.
    let set1 = engine.handle_call(
        ADMIN,
        &req(
            "set_shell_config",
            &[("accent", "emerald"), ("layout", "taskbar")],
        ),
        3,
    );
    assert_eq!(set1.status, Ok(()));
    assert_eq!(
        (
            set1.payload.get("accent").and_then(Value::as_str),
            set1.payload.get("wallpaper").and_then(Value::as_str),
            set1.payload.get("layout").and_then(Value::as_str),
            set1.payload.get("topbar").and_then(Value::as_str),
            set1.payload.get("controls").and_then(Value::as_str),
        ),
        (
            Some("emerald"),
            Some("fjord"),
            Some("taskbar"),
            Some("adaptive"),
            Some("right"),
        )
    );

    // Partial update 2: wallpaper + topbar + controls + theme=light preserves accent & layout.
    let set2 = engine.handle_call(
        ADMIN,
        &req(
            "set_shell_config",
            &[
                ("wallpaper", "carbon"),
                ("topbar", "floating"),
                ("controls", "left"),
                ("theme", "light"),
            ],
        ),
        4,
    );
    assert_eq!(set2.status, Ok(()));
    assert_eq!(engine.theme, "light");
    assert_eq!(
        (
            set2.payload.get("accent").and_then(Value::as_str),
            set2.payload.get("wallpaper").and_then(Value::as_str),
            set2.payload.get("layout").and_then(Value::as_str),
            set2.payload.get("topbar").and_then(Value::as_str),
            set2.payload.get("controls").and_then(Value::as_str),
        ),
        (
            Some("emerald"),
            Some("carbon"),
            Some("taskbar"),
            Some("floating"),
            Some("left"),
        )
    );

    // Invalid enum values are rejected cleanly with Invalid without mutating state.
    for (k, bad_v) in [
        ("accent", "neon"),
        ("wallpaper", "sunset"),
        ("layout", "panel"),
        ("topbar", "hidden"),
        ("controls", "center"),
        ("theme", "sepia"),
    ] {
        let resp = engine.handle_call(ADMIN, &req("set_shell_config", &[(k, bad_v)]), 5);
        assert_eq!(
            resp.status,
            Err(RBusError::Invalid),
            "expected reject for {k}={bad_v}"
        );
    }
    assert_eq!(engine.theme, "light");

    // Authority enforcement: ungranted AGENT denied; READ allows query only; ADMIN allows set.
    assert_eq!(
        engine
            .handle_call(AGENT, &req("shell_config", &[]), 6)
            .status,
        Err(RBusError::Denied)
    );
    let read_grant = GrantIssuePayload {
        subject: AGENT.subject,
        scope: ResourceScope::service("ui").unwrap(),
        actions: ActionMask::READ,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: Some(1000),
        snapshot_name: None,
    };
    engine.handle_grant_issue(ADMIN, read_grant, 7).unwrap();
    assert_eq!(
        engine
            .handle_call(AGENT, &req("shell_config", &[]), 8)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &req("set_shell_config", &[("accent", "emerald")]), 9)
            .status,
        Err(RBusError::Denied)
    );
    let write_grant = GrantIssuePayload {
        subject: AGENT.subject,
        scope: ResourceScope::service("ui").unwrap(),
        actions: ActionMask::WRITE,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: Some(1000),
        snapshot_name: None,
    };
    engine.handle_grant_issue(ADMIN, write_grant, 10).unwrap();
    // WRITE covers the caller's own windows; global shell config requires ADMIN.
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &req("set_shell_config", &[("accent", "emerald")]),
                11
            )
            .status,
        Err(RBusError::Denied)
    );
    let admin_grant = GrantIssuePayload {
        subject: AGENT.subject,
        scope: ResourceScope::service("ui").unwrap(),
        actions: ActionMask::ADMIN,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        expires_tick: Some(1000),
        snapshot_name: None,
    };
    engine.handle_grant_issue(ADMIN, admin_grant, 12).unwrap();
    let ok_agent = engine.handle_call(
        AGENT,
        &req("set_shell_config", &[("accent", "emerald")]),
        13,
    );
    assert_eq!(ok_agent.status, Ok(()));
    assert_eq!(
        ok_agent.payload.get("accent").and_then(Value::as_str),
        Some("emerald")
    );
}

#[test]
fn ui_trusted_prompt_actions_enforce_admin_only_authority_and_block_captures() {
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(MockUi::new()));

    let show_args = || {
        alloc::vec![
            ("prompt_id", Value::U64(42)),
            ("kind", Value::Str(String::from("pairing"))),
            ("title", Value::Str(String::from("Pair External Agent"))),
            ("actor", Value::Str(String::from("mcp-bridge"))),
            (
                "action_summary",
                Value::Str(String::from("Confirm pairing code 482-910")),
            ),
            (
                "detail_lines",
                Value::List(alloc::vec![
                    Value::Str(String::from("Code: 482-910")),
                    Value::Str(String::from("WARNING: External agent control")),
                ]),
            ),
            ("agent_reason", Value::Str(String::from("Attach local IDE")),),
            ("digest_short", Value::Str(String::from("deadbeef1234"))),
        ]
    };

    // 1. Non-admin callers (ungranted, WRITE, and even delegated service:ui ADMIN) are DENIED!
    for action in [
        "trusted_prompt_show",
        "trusted_prompt_poll",
        "trusted_prompt_dismiss",
    ] {
        let args = if action == "trusted_prompt_show" {
            show_args()
        } else {
            Vec::new()
        };
        let resp = engine.handle_call(AGENT, &ui_req(action, args), 1);
        assert_eq!(resp.status, Err(RBusError::Denied), "ungranted {action}");
    }
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::service("ui").unwrap(),
                actions: ActionMask::ADMIN,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(1000),
                snapshot_name: None,
            },
            2,
        )
        .unwrap();
    for action in [
        "trusted_prompt_show",
        "trusted_prompt_poll",
        "trusted_prompt_dismiss",
    ] {
        let args = if action == "trusted_prompt_show" {
            show_args()
        } else {
            Vec::new()
        };
        let resp = engine.handle_call(AGENT, &ui_req(action, args), 3);
        assert_eq!(
            resp.status,
            Err(RBusError::Denied),
            "delegated ADMIN grant must NOT unlock {action}"
        );
        assert_eq!(
            resp.payload.get("error").and_then(Value::as_str),
            Some("admin_required"),
            "{action}"
        );
    }

    // 2. Open a regular window, then ADMIN shows trusted prompt: screenshot + capture are DENIED.
    let opened = engine.handle_call(
        ADMIN,
        &ui_req(
            "open",
            alloc::vec![
                ("title", Value::Str(String::from("Demo"))),
                ("x", Value::U64(40)),
                ("y", Value::U64(40)),
                ("w", Value::U64(320)),
                ("h", Value::U64(220)),
            ],
        ),
        4,
    );
    assert_eq!(opened.status, Ok(()));
    let wid = opened
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap();

    let shown = engine.handle_call(ADMIN, &ui_req("trusted_prompt_show", show_args()), 5);
    assert_eq!(shown.status, Ok(()));
    assert_eq!(
        shown.payload.get("prompt_id").and_then(Value::as_u64),
        Some(42)
    );
    assert_eq!(
        shown.payload.get("arming_delay_ms").and_then(Value::as_u64),
        Some(800)
    );

    // Trusted prompt does NOT appear in ui.windows.
    let wins = engine.handle_call(ADMIN, &ui_req("windows", Vec::new()), 6);
    assert_eq!(wins.status, Ok(()));
    assert_eq!(
        wins.payload
            .get("windows")
            .and_then(Value::as_list)
            .map(<[Value]>::len),
        Some(1)
    );

    // Poll while active reports active=true, active_prompt_id=42, no decision yet.
    let poll_active = engine.handle_call(ADMIN, &ui_req("trusted_prompt_poll", Vec::new()), 7);
    assert_eq!(poll_active.status, Ok(()));
    assert_eq!(
        poll_active.payload.get("active").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        poll_active
            .payload
            .get("active_prompt_id")
            .and_then(Value::as_u64),
        Some(42)
    );
    assert_eq!(
        poll_active
            .payload
            .get("has_decision")
            .and_then(Value::as_bool),
        Some(false)
    );

    // Screenshot and capture are blocked even for ADMIN while trusted prompt is active!
    let shot = engine.handle_call(
        ADMIN,
        &ui_req(
            "screenshot",
            alloc::vec![("path", Value::Str(String::from("/work/blocked.png")))],
        ),
        8,
    );
    assert_eq!(shot.status, Err(RBusError::Denied));
    assert_eq!(
        shot.payload.get("error").and_then(Value::as_str),
        Some("trusted_prompt_active")
    );

    let cap = engine.handle_call(
        ADMIN,
        &ui_req(
            "capture",
            alloc::vec![
                ("window_id", Value::U64(wid)),
                ("auth_x", Value::U64(40)),
                ("auth_y", Value::U64(40)),
                ("auth_w", Value::U64(320)),
                ("auth_h", Value::U64(220)),
                ("x", Value::U64(50)),
                ("y", Value::U64(60)),
                ("w", Value::U64(100)),
                ("h", Value::U64(80)),
            ],
        ),
        9,
    );
    assert_eq!(cap.status, Err(RBusError::Denied));

    // Dismissing records Dismissed decision and resumes screenshot + capture cleanly.
    let dismissed = engine.handle_call(
        ADMIN,
        &ui_req(
            "trusted_prompt_dismiss",
            alloc::vec![("prompt_id", Value::U64(42))],
        ),
        10,
    );
    assert_eq!(dismissed.status, Ok(()));
    assert_eq!(
        dismissed.payload.get("dismissed").and_then(Value::as_bool),
        Some(true)
    );

    let poll_after = engine.handle_call(ADMIN, &ui_req("trusted_prompt_poll", Vec::new()), 11);
    assert_eq!(poll_after.status, Ok(()));
    assert_eq!(
        poll_after.payload.get("active").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        poll_after
            .payload
            .get("has_decision")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        poll_after
            .payload
            .get("decision_prompt_id")
            .and_then(Value::as_u64),
        Some(42)
    );
    assert_eq!(
        poll_after.payload.get("decision").and_then(Value::as_str),
        Some("dismissed")
    );

    let cap_ok = engine.handle_call(
        ADMIN,
        &ui_req(
            "capture",
            alloc::vec![
                ("window_id", Value::U64(wid)),
                ("auth_x", Value::U64(40)),
                ("auth_y", Value::U64(40)),
                ("auth_w", Value::U64(320)),
                ("auth_h", Value::U64(220)),
                ("x", Value::U64(50)),
                ("y", Value::U64(60)),
                ("w", Value::U64(100)),
                ("h", Value::U64(80)),
            ],
        ),
        12,
    );
    assert_eq!(cap_ok.status, Ok(()));

    // 3. Verify ui.action -> ui.poll_event propagates origin="synthetic" and synthetic_admin=true.
    let act = engine.handle_call(
        ADMIN,
        &ui_req(
            "action",
            alloc::vec![
                ("window_id", Value::U64(wid)),
                ("node_id", Value::U64(1)),
                ("action", Value::Str(String::from("click"))),
            ],
        ),
        13,
    );
    assert_eq!(act.status, Ok(()));
    let ev = engine.handle_call(
        ADMIN,
        &ui_req("poll_event", alloc::vec![("window_id", Value::U64(wid))]),
        14,
    );
    assert_eq!(ev.status, Ok(()));
    assert_eq!(
        ev.payload.get("origin").and_then(Value::as_str),
        Some("synthetic")
    );
    assert_eq!(
        ev.payload.get("is_hardware").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        ev.payload.get("synthetic_admin").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn ui_display_mode_2560x1600_scale_125_and_telemetry_wifi_ssid_brightness() {
    let mut engine = seeded_engine();
    engine.attach_ui(Box::new(MockUi::new()));

    // 1. `ui.set_display_mode` accepts 2560x1600 and up to 3840x2160, rejecting >3840x2160.
    let dm_2560 = engine.handle_call(
        ADMIN,
        &ui_req(
            "set_display_mode",
            alloc::vec![("width", Value::U64(2560)), ("height", Value::U64(1600))],
        ),
        1,
    );
    assert_eq!(dm_2560.status, Ok(()));

    let dm_4k = engine.handle_call(
        ADMIN,
        &ui_req(
            "set_display_mode",
            alloc::vec![("width", Value::U64(3840)), ("height", Value::U64(2160))],
        ),
        2,
    );
    assert_eq!(dm_4k.status, Ok(()));

    let dm_bad = engine.handle_call(
        ADMIN,
        &ui_req(
            "set_display_mode",
            alloc::vec![("width", Value::U64(4096)), ("height", Value::U64(2160))],
        ),
        3,
    );
    assert_eq!(dm_bad.status, Err(RBusError::Invalid));

    // 2. `ui.set_scale` accepts 125% (100 | 125 | 150 | 200) and rejects 133%.
    let sc_125 = engine.handle_call(
        ADMIN,
        &ui_req("set_scale", alloc::vec![("scale_pct", Value::U64(125))]),
        4,
    );
    assert_eq!(sc_125.status, Ok(()));
    assert_eq!(
        sc_125.payload.get("scale_pct").and_then(Value::as_u64),
        Some(125)
    );

    let sc_bad = engine.handle_call(
        ADMIN,
        &ui_req("set_scale", alloc::vec![("scale_pct", Value::U64(133))]),
        5,
    );
    assert_eq!(sc_bad.status, Err(RBusError::Invalid));

    // 3. `ui.set_telemetry` accepts optional `wifi_ssid` and `brightness_pct` (15..=100).
    let tel = engine.handle_call(
        ADMIN,
        &ui_req(
            "set_telemetry",
            alloc::vec![
                ("wifi_connected", Value::Bool(true)),
                ("wifi_ssid", Value::Str(String::from("RusticLab-5G"))),
                ("brightness_pct", Value::U64(65)),
            ],
        ),
        6,
    );
    assert_eq!(tel.status, Ok(()));
    assert_eq!(
        tel.payload.get("wifi_ssid").and_then(Value::as_str),
        Some("RusticLab-5G")
    );
    assert_eq!(
        tel.payload.get("brightness_pct").and_then(Value::as_u64),
        Some(65)
    );

    let bad_bright = engine.handle_call(
        ADMIN,
        &ui_req(
            "set_telemetry",
            alloc::vec![("brightness_pct", Value::U64(5))],
        ),
        7,
    );
    assert_eq!(bad_bright.status, Err(RBusError::Invalid));
}
