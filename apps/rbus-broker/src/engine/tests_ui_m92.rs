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

    // 4. Authority enforcement: ungranted AGENT denied; READ denied; WRITE allowed.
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
    let ok_agent = engine.handle_call(
        AGENT,
        &ui_req(
            "shell_overlay",
            alloc::vec![("overlay", Value::Str(String::from("overview")))],
        ),
        15,
    );
    assert_eq!(ok_agent.status, Ok(()));
    assert_eq!(
        ok_agent.payload.get("overlay").and_then(Value::as_str),
        Some("overview")
    );
}
