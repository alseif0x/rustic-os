// SPDX-License-Identifier: Apache-2.0
//! Integration tests for Wave 3 / `M128` Part 2: Isolated Observable & Human-Takeover Agent
//! Workspaces (`#254`), Mission Control Space/Owner Tagging Hook, and Contention/Dispatch
//! Metrics.
//!
//! Compiles and passes identically under both default features and Clean Edition
//! (`--no-default-features --test agent_workspaces`).

use rustic_ui::input::{KEY_DELETE, KEY_ESC, KEY_Q, KEY_TAB};
use rustic_ui::{
    AGENT_WORKSPACES_SCHEMA, AgentSyntheticEvent, AgentWorkspaceError, AgentWorkspaceManager,
    Desktop, HumanInputEvent, InputDispatchMode, InputEvent, InputOrigin, Modifiers, MouseButton,
    OverviewControl, Rect, Role, ScopeGrantVerification, ShellOverlayKind, TrustedPromptKind,
    TrustedPromptRequest, WORKSPACE_COUNT, WorkspaceLifecycleState, WorkspaceOwner,
    detect_reserved_human_shortcut, measure_contention_and_dispatch,
};

fn build_setup() -> (AgentWorkspaceManager, u64, u64, u64) {
    let mut mgr = AgentWorkspaceManager::new();
    let human_ws = mgr.create_human_workspace(1, 0, "Human Personal").unwrap();
    let worker_a = mgr
        .create_agent_workspace(2, 1001, 42, 1, "Agent Docs")
        .unwrap();
    let worker_b = mgr
        .create_agent_workspace(3, 1002, 43, 2, "Agent Build")
        .unwrap();
    mgr.attach_surface(
        human_ws,
        10,
        Rect::new(40, 40, 640, 420),
        640 * 420 * 4,
        false,
    )
    .unwrap();
    mgr.attach_surface(worker_a, 20, Rect::new(0, 0, 560, 360), 560 * 360 * 4, true)
        .unwrap();
    mgr.attach_surface(worker_b, 30, Rect::new(0, 0, 560, 360), 560 * 360 * 4, true)
        .unwrap();
    (mgr, human_ws, worker_a, worker_b)
}

fn click(x: i32, y: i32) -> AgentSyntheticEvent {
    AgentSyntheticEvent::VirtualPointerClick {
        x,
        y,
        button: MouseButton::Left,
    }
}

fn grant(
    grant_id: u64,
    space_id: u32,
    issued_tick: u64,
    expires_tick: u64,
    digest: &str,
) -> ScopeGrantVerification {
    ScopeGrantVerification {
        grant_id,
        session_id: 1001,
        mission_id: 42,
        space_id,
        issued_tick,
        expires_tick,
        scope_digest: String::from(digest),
    }
}

#[test]
fn continuous_human_typing_with_two_concurrent_agents_and_window_move_enforcement() {
    let (mut mgr, human_ws, worker_a, worker_b) = build_setup();

    let inv = mgr.security_invariants();
    assert_eq!(inv.schema_version, AGENT_WORKSPACES_SCHEMA);
    assert_eq!(AGENT_WORKSPACES_SCHEMA, "rustic-agent-workspaces-v1");
    assert!(inv.separate_desktop_is_not_security_boundary);
    assert_eq!(
        inv.default_dispatch_mode,
        InputDispatchMode::SemanticActionDefault
    );
    assert!(inv.physical_input_unconditionally_authoritative);

    mgr.dispatch_human_input(
        human_ws,
        HumanInputEvent::ClipboardCopy {
            text: String::from("HUMAN_SECRET_NOTE"),
        },
        InputOrigin::Hardware,
        1,
    )
    .unwrap();
    mgr.dispatch_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::ClipboardWrite {
            text: String::from("AGENT_A_CLIP"),
        },
        2,
    )
    .unwrap();
    mgr.dispatch_agent_input(
        worker_b,
        30,
        AgentSyntheticEvent::ClipboardWrite {
            text: String::from("AGENT_B_CLIP"),
        },
        3,
    )
    .unwrap();

    let typed = "RusticOS human typing stays 100% isolated from concurrent agent workers!";
    for (idx, ch) in typed.chars().enumerate() {
        let tick = 10 + (idx as u64 * 5);
        let h_out = mgr
            .dispatch_human_input(
                human_ws,
                HumanInputEvent::TypeChar {
                    ch,
                    modifiers: Modifiers::default(),
                },
                InputOrigin::Hardware,
                tick,
            )
            .unwrap();
        assert_eq!(h_out.focused_window, Some(10));

        let a_out = mgr
            .dispatch_agent_input(
                worker_a,
                20,
                AgentSyntheticEvent::SemanticAction {
                    action: String::from("editor.insert"),
                    target_node: 100 + idx as u32,
                    arg: format!("chunk-{idx}"),
                    target_resource: String::from("/missions/42/doc.md"),
                },
                tick + 1,
            )
            .unwrap();
        assert_eq!(
            a_out.dispatch_mode,
            InputDispatchMode::SemanticActionDefault
        );

        let b_out = mgr
            .dispatch_agent_input(
                worker_b,
                30,
                click(
                    20 + ((idx as i32 * 7) % 480),
                    20 + ((idx as i32 * 11) % 300),
                ),
                tick + 2,
            )
            .unwrap();
        assert_eq!(
            b_out.dispatch_mode,
            InputDispatchMode::SurfaceScopedVirtualPointer
        );

        mgr.dispatch_agent_input(
            worker_b,
            30,
            AgentSyntheticEvent::VirtualKey {
                code: 30,
                ch: Some('X'),
                modifiers: Modifiers::default(),
            },
            tick + 3,
        )
        .unwrap();
    }

    assert_eq!(mgr.workspace_editor_text(human_ws), Some(typed));
    assert_eq!(mgr.workspace_focused_window(human_ws), Some(10));
    assert_eq!(mgr.workspace_clipboard(human_ws), Some("HUMAN_SECRET_NOTE"));
    assert_eq!(mgr.workspace_clipboard(worker_a), Some("AGENT_A_CLIP"));
    assert_eq!(mgr.workspace_clipboard(worker_b), Some("AGENT_B_CLIP"));
    assert_eq!(mgr.stolen_focus_count(), 0);
    assert_eq!(mgr.misplaced_keystrokes(), 0);
    assert_eq!(mgr.clipboard_crossovers(), 0);

    // Window move across virtual desktops preserves ownership, space_id, and RBus token.
    let before = mgr.surface_binding(20).unwrap().clone();
    let after = mgr.move_window_across_desktops(20, 0, 5_000).unwrap();
    assert_eq!(after.virtual_desktop, 0);
    assert_eq!(after.workspace_id, before.workspace_id);
    assert_eq!(after.space_id, before.space_id);
    assert_eq!(
        after.owner,
        WorkspaceOwner::Agent {
            session_id: 1001,
            mission_id: 42
        }
    );
    assert_eq!(after.rbus_enforcement_token, before.rbus_enforcement_token);

    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 10, click(80, 80), 5_010),
        Err(AgentWorkspaceError::HumanFocusProtected { target_window: 10 })
    );
    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 30, click(80, 80), 5_020),
        Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
            workspace_id: worker_a,
            target_window: 30,
        })
    );

    // Mission Control Space/Owner Hook keeps default 4-workspace layout intact.
    let mut desktop = Desktop::new(1280, 800);
    assert_eq!(WORKSPACE_COUNT, 4);
    for ws in 0..4 {
        assert_eq!(desktop.workspace_owner_label(ws), None);
        assert_eq!(desktop.desktop_space_owner(ws), None);
    }
    assert!(desktop.set_desktop_space_owner(0, 1, "Human"));
    assert!(desktop.set_desktop_space_owner(1, 2, "Agent:m42"));
    assert!(desktop.set_desktop_space_owner(2, 3, "Agent:m43"));
    assert!(!desktop.set_desktop_space_owner(4, 9, "OutOfRange"));
    assert_eq!(
        desktop.workspace_owner_label(0).as_deref(),
        Some("S1:Human")
    );
    assert_eq!(
        desktop.workspace_owner_label(1).as_deref(),
        Some("S2:Agent:m42")
    );
    assert_eq!(desktop.desktop_space_owner(2), Some((3, "Agent:m43")));
    assert_eq!(desktop.workspace_owner_label(3), None);

    desktop.set_shell_overlay(ShellOverlayKind::MissionControl);
    let _ = desktop.render();
    for ws in 0..WORKSPACE_COUNT {
        assert!(desktop.overview_workspace_rect(ws).is_some());
    }
    assert!(desktop.set_desktop_space_owner(1, 2, "   "));
    assert_eq!(desktop.workspace_owner_label(1), None);
}

#[test]
fn mid_drag_takeover_session_revocation_reassignment_and_lock_drain_zero_stale_input() {
    let (mut mgr, human_ws, worker_a, worker_b) = build_setup();

    // 1. Mid-drag synthetic queue + in_flight_effects.
    mgr.dispatch_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::VirtualDragStart {
            x: 100,
            y: 100,
            payload: String::from("/missions/42/patch.diff"),
        },
        100,
    )
    .unwrap();
    mgr.dispatch_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::VirtualDragStep { x: 180, y: 140 },
        110,
    )
    .unwrap();
    mgr.enqueue_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::VirtualDragDrop { x: 240, y: 180 },
        120,
    )
    .unwrap();
    mgr.enqueue_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::VirtualKey {
            code: 30,
            ch: Some('Z'),
            modifiers: Modifiers::default(),
        },
        121,
    )
    .unwrap();
    assert_eq!(mgr.queued_synthetic_count(worker_a), Some(2));

    assert_eq!(
        mgr.take_over(worker_a, InputOrigin::Synthetic, 200),
        Err(AgentWorkspaceError::HardwareOriginRequired)
    );
    let takeover = mgr.take_over(worker_a, InputOrigin::Hardware, 200).unwrap();
    assert_eq!(takeover.drained_synthetic_events, 2);
    assert_eq!(
        takeover.aborted_active_drag.as_ref().unwrap().payload,
        "/missions/42/patch.diff"
    );
    assert!(takeover.worker_suspended);
    assert!(takeover.resume_requires_fresh_scope_check);
    assert!(!takeover.in_flight_effects.is_empty());
    assert!(
        takeover
            .a11y_announcement
            .contains("Human took over workspace")
    );
    assert_eq!(mgr.queued_synthetic_count(worker_a), Some(0));
    assert_eq!(
        mgr.workspace_state(worker_a),
        Some(WorkspaceLifecycleState::HumanTakenOver)
    );
    assert_eq!(mgr.process_next_synthetic_event(worker_a, 210), Ok(None));
    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 20, click(120, 120), 215),
        Err(AgentWorkspaceError::WorkspaceSuspended {
            workspace_id: worker_a,
            state: WorkspaceLifecycleState::HumanTakenOver,
        })
    );

    // Stale, expired, mismatched, and synthetic release attempts fail closed.
    for bad in [
        grant(90, 2, 150, 1_000, "sha256:stale"),
        grant(91, 2, 210, 240, "sha256:expired"),
        grant(92, 99, 220, 1_000, "sha256:wrongspace"),
    ] {
        assert!(matches!(
            mgr.release_control(worker_a, InputOrigin::Hardware, 250, &bad),
            Err(AgentWorkspaceError::FreshScopeGrantRequired(_))
        ));
    }
    let fresh = grant(93, 2, 240, 2_000, "sha256:fresh-post-takeover");
    assert_eq!(
        mgr.release_control(worker_a, InputOrigin::Synthetic, 260, &fresh),
        Err(AgentWorkspaceError::HardwareOriginRequired)
    );
    let resumed = mgr
        .release_control(worker_a, InputOrigin::Hardware, 260, &fresh)
        .unwrap();
    assert_eq!(resumed.state, WorkspaceLifecycleState::Active);

    // 2. Window reassignment drains pending synthetic input so ZERO lands in reassigned window.
    mgr.enqueue_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::VirtualKey {
            code: 30,
            ch: Some('Q'),
            modifiers: Modifiers::default(),
        },
        300,
    )
    .unwrap();
    assert_eq!(mgr.reassign_window(20, human_ws, 310), Ok(1));
    assert_eq!(mgr.queued_synthetic_count(worker_a), Some(0));
    assert_eq!(mgr.workspace_editor_text(human_ws), Some(""));
    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 20, click(40, 40), 320),
        Err(AgentWorkspaceError::HumanFocusProtected { target_window: 20 })
    );

    // 3. Trusted System Prompt activation drains all queued synthetic events.
    mgr.enqueue_agent_input(worker_b, 30, click(100, 100), 400)
        .unwrap();
    let prompt_drain = mgr.set_trusted_prompt_active(true, 410).unwrap();
    assert_eq!(prompt_drain.drained_synthetic_events, 1);
    assert_eq!(mgr.queued_synthetic_count(worker_b), Some(0));
    assert_eq!(
        mgr.dispatch_agent_input(worker_b, 30, click(100, 100), 420),
        Err(AgentWorkspaceError::ProtectedPromptDenied)
    );
    let _ = mgr.set_trusted_prompt_active(false, 430);

    // 4. Session revocation drains queued events + aborts active drag.
    mgr.dispatch_agent_input(
        worker_b,
        30,
        AgentSyntheticEvent::VirtualDragStart {
            x: 50,
            y: 50,
            payload: String::from("/missions/43/build.log"),
        },
        440,
    )
    .unwrap();
    mgr.enqueue_agent_input(
        worker_b,
        30,
        AgentSyntheticEvent::VirtualDragDrop { x: 200, y: 200 },
        445,
    )
    .unwrap();
    let rev_drain = mgr.revoke_session(1002, 450);
    assert_eq!(
        (
            rev_drain.drained_synthetic_events,
            rev_drain.aborted_drags,
            rev_drain.suspended_workers
        ),
        (1, 1, 1)
    );
    assert_eq!(
        mgr.workspace_state(worker_b),
        Some(WorkspaceLifecycleState::SessionRevoked)
    );
    assert_eq!(
        mgr.dispatch_agent_input(worker_b, 30, AgentSyntheticEvent::ClipboardRead, 460),
        Err(AgentWorkspaceError::SessionRevoked(1002))
    );

    // 5. Screen lock drains queued events and wipes Desktop ephemeral clipboard/previews.
    let worker_c = mgr
        .create_agent_workspace(4, 1003, 44, 3, "Agent QA")
        .unwrap();
    mgr.attach_surface(worker_c, 40, Rect::new(0, 0, 400, 300), 400 * 300 * 4, true)
        .unwrap();
    mgr.enqueue_agent_input(
        worker_c,
        40,
        AgentSyntheticEvent::VirtualPointerMove { x: 80, y: 80 },
        500,
    )
    .unwrap();
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_clipboard("EPHEMERAL_LOCK_CLIP");
    desktop.push_notification(String::from("Private"), String::from("Secret preview"));
    let lock_drain = mgr.on_screen_lock_with_desktop(&mut desktop, 510);
    assert!(mgr.is_screen_locked());
    assert_eq!(lock_drain.drained_synthetic_events, 1);
    assert_eq!(mgr.queued_synthetic_count(worker_c), Some(0));
    assert!(desktop.clipboard().is_empty());
    assert!(desktop.notifications().is_empty());
    assert!(desktop.notification_inbox().is_empty());
    assert_eq!(
        mgr.dispatch_agent_input(
            worker_c,
            40,
            AgentSyntheticEvent::VirtualPointerMove { x: 90, y: 90 },
            520,
        ),
        Err(AgentWorkspaceError::LockScreenProtected)
    );
}

#[test]
fn virtual_pointer_bounds_trusted_prompt_lock_screen_and_reserved_shortcuts_fail_closed() {
    let (mut mgr, human_ws, worker_a, worker_b) = build_setup();

    // Out-of-bounds virtual pointer and semantic-only surface both fail closed.
    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 20, click(900, 900), 10),
        Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
            workspace_id: worker_a,
            target_window: 20,
        })
    );
    mgr.attach_surface(
        worker_a,
        21,
        Rect::new(0, 0, 300, 200),
        300 * 200 * 4,
        false,
    )
    .unwrap();
    assert_eq!(
        mgr.dispatch_agent_input(
            worker_a,
            21,
            AgentSyntheticEvent::VirtualPointerMove { x: 50, y: 50 },
            15,
        ),
        Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
            workspace_id: worker_a,
            target_window: 21,
        })
    );
    assert!(
        mgr.dispatch_agent_input(
            worker_a,
            21,
            AgentSyntheticEvent::SemanticAction {
                action: String::from("list"),
                target_node: 1,
                arg: String::new(),
                target_resource: String::from("/missions/42"),
            },
            16,
        )
        .is_ok()
    );

    // Human window, other agent window, and cross-workspace clipboards fail closed.
    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 10, click(60, 60), 20),
        Err(AgentWorkspaceError::HumanFocusProtected { target_window: 10 })
    );
    assert_eq!(
        mgr.dispatch_agent_input(worker_a, 30, click(20, 20), 21),
        Err(AgentWorkspaceError::UnauthorizedSurfaceTarget {
            workspace_id: worker_a,
            target_window: 30,
        })
    );
    assert_eq!(
        mgr.attempt_cross_workspace_clipboard(worker_a, human_ws, 25),
        Err(AgentWorkspaceError::CrossWorkspaceClipboardDenied {
            source_workspace: worker_a,
            target_workspace: human_ws,
        })
    );
    assert_eq!(
        mgr.attempt_cross_workspace_clipboard(worker_a, worker_b, 26),
        Err(AgentWorkspaceError::CrossWorkspaceClipboardDenied {
            source_workspace: worker_a,
            target_workspace: worker_b,
        })
    );

    // Reserved human shortcuts: denied to agent virtual input, authoritative for Hardware human.
    let cases = [
        (
            KEY_Q,
            Modifiers {
                meta: true,
                ..Modifiers::default()
            },
            "Super+*",
        ),
        (
            KEY_TAB,
            Modifiers {
                alt: true,
                ..Modifiers::default()
            },
            "Alt+Tab",
        ),
        (
            KEY_DELETE,
            Modifiers {
                ctrl: true,
                alt: true,
                ..Modifiers::default()
            },
            "Ctrl+Alt+Del",
        ),
        (KEY_ESC, Modifiers::default(), "Esc"),
    ];
    for (idx, (code, modifiers, name)) in cases.into_iter().enumerate() {
        assert_eq!(detect_reserved_human_shortcut(code, modifiers), Some(name));
        assert_eq!(
            mgr.dispatch_agent_input(
                worker_a,
                20,
                AgentSyntheticEvent::VirtualKey {
                    code,
                    ch: None,
                    modifiers,
                },
                30 + idx as u64,
            ),
            Err(AgentWorkspaceError::ReservedShortcutProtected(name))
        );
        let h = mgr
            .dispatch_human_input(
                human_ws,
                HumanInputEvent::KeyPress { code, modifiers },
                InputOrigin::Hardware,
                40 + idx as u64,
            )
            .unwrap();
        assert_eq!(h.reserved_shortcut_handled, Some(name));
    }

    // ADR-0007 Trusted System Prompt rejects agent & synthetic confirmation.
    assert_eq!(
        mgr.attempt_agent_trusted_prompt_confirm(worker_a, InputOrigin::Synthetic, 50),
        Err(AgentWorkspaceError::ProtectedPromptDenied)
    );
    assert_eq!(
        mgr.attempt_agent_trusted_prompt_confirm(worker_a, InputOrigin::Hardware, 51),
        Err(AgentWorkspaceError::ProtectedPromptDenied)
    );
    let mut desktop = Desktop::new(1280, 800);
    desktop.show_trusted_prompt(TrustedPromptRequest {
        prompt_id: 77,
        kind: TrustedPromptKind::Approval,
        title: String::from("Approve Mission Merge"),
        actor: String::from("agent:1001/mission-42"),
        action_summary: String::from("Merge branch into /work/demo"),
        detail_lines: vec![String::from("Target: /work/demo")],
        agent_reason: Some(String::from("Tests passed")),
        digest_short: String::from("abcd1234"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms: 1_000,
    });
    desktop.set_trusted_prompt_clock_ms(2_000);
    let _ = desktop.handle_input_with_origin(
        InputEvent::Key {
            code: 28,
            pressed: true,
        },
        InputOrigin::Synthetic,
    );
    assert!(desktop.has_trusted_prompt());
    assert_eq!(desktop.poll_trusted_prompt_decision(), None);

    // Lock screen rejects agent & synthetic dismissal; human Hardware unlock succeeds.
    let _ = mgr.on_screen_lock(60);
    for (ws, origin, tick) in [
        (worker_a, InputOrigin::Synthetic, 61),
        (worker_a, InputOrigin::Hardware, 62),
        (human_ws, InputOrigin::Synthetic, 63),
    ] {
        assert_eq!(
            mgr.attempt_agent_lock_screen_dismiss(ws, origin, tick),
            Err(AgentWorkspaceError::LockScreenProtected)
        );
    }
    mgr.attempt_agent_lock_screen_dismiss(human_ws, InputOrigin::Hardware, 64)
        .unwrap();
    assert!(!mgr.is_screen_locked());
}

#[test]
fn labeled_overview_a11y_controls_semantic_tree_and_clean_stop_reclamation() {
    let (mut mgr, _human_ws, worker_a, worker_b) = build_setup();
    mgr.dispatch_agent_input(
        worker_a,
        20,
        AgentSyntheticEvent::SemanticAction {
            action: String::from("files.search"),
            target_node: 5,
            arg: String::from("TODO"),
            target_resource: String::from("/missions/42"),
        },
        10,
    )
    .unwrap();

    let overview = mgr.overview_entries();
    assert_eq!(overview.len(), 3);
    let row_a = overview
        .iter()
        .find(|e| e.workspace_id == worker_a)
        .unwrap();
    assert_eq!(
        (row_a.space_id, row_a.session_id, row_a.mission_id),
        (2, 1001, 42)
    );
    assert_eq!(row_a.surface_bytes, 560 * 360 * 4);
    assert!(row_a.frame_time_us > 0 && row_a.input_latency_us > 0);
    assert!(row_a.active_action.contains("files.search"));
    for ctrl in [
        OverviewControl::Observe,
        OverviewControl::Pause,
        OverviewControl::TakeOver,
        OverviewControl::Stop,
    ] {
        assert!(row_a.available_controls.contains(&ctrl));
    }

    let status = mgr.a11y_workspace_status(worker_a).unwrap();
    assert!(status.contains("Agent session 1001 mission 42"));
    assert!(status.contains("space=2"));
    assert!(status.contains("surface_bytes="));
    assert!(status.contains("Take Over"));

    let tree = mgr.to_overview_semantic_tree(Rect::new(0, 0, 960, 600));
    assert!(tree.nodes.iter().any(|n| {
        n.name == "security_honesty_notice" && n.text.contains("OS Spaces and RBus enforce")
    }));
    assert!(
        tree.nodes
            .iter()
            .any(|n| n.role == Role::Button && n.name == format!("ws_{worker_a}_take_over"))
    );
    assert!(
        tree.nodes
            .iter()
            .any(|n| n.role == Role::Button && n.name == format!("ws_{worker_a}_stop"))
    );

    assert!(
        mgr.handle_overview_control(
            worker_a,
            OverviewControl::Observe,
            InputOrigin::Hardware,
            20,
            None
        )
        .unwrap()
        .contains("Observing")
    );
    assert_eq!(
        mgr.handle_overview_control(
            worker_a,
            OverviewControl::Pause,
            InputOrigin::Synthetic,
            21,
            None
        ),
        Err(AgentWorkspaceError::HardwareOriginRequired)
    );
    assert!(
        mgr.handle_overview_control(
            worker_a,
            OverviewControl::Pause,
            InputOrigin::Hardware,
            22,
            None
        )
        .unwrap()
        .contains("Paused")
    );
    assert!(
        mgr.handle_overview_control(
            worker_a,
            OverviewControl::TakeOver,
            InputOrigin::Hardware,
            30,
            None
        )
        .unwrap()
        .contains("Human took over workspace")
    );

    let fresh = grant(500, 2, 35, 900, "sha256:fresh-500");
    assert!(
        mgr.handle_overview_control(
            worker_a,
            OverviewControl::ReleaseControl,
            InputOrigin::Hardware,
            40,
            Some(&fresh),
        )
        .unwrap()
        .contains("Active")
    );

    let stop_a = mgr
        .stop_workspace(worker_a, InputOrigin::Hardware, 50)
        .unwrap();
    assert_eq!(stop_a.allocated_bytes, 560 * 360 * 4);
    assert_eq!(stop_a.reclaimed_bytes, stop_a.allocated_bytes);
    assert!(stop_a.all_memory_reclaimed);
    assert_eq!(mgr.workspace_live_bytes(worker_a), Some(0));
    assert_eq!(
        mgr.workspace_state(worker_a),
        Some(WorkspaceLifecycleState::Stopped)
    );
    assert!(
        mgr.handle_overview_control(
            worker_b,
            OverviewControl::Stop,
            InputOrigin::Hardware,
            55,
            None
        )
        .unwrap()
        .contains("reclaimed")
    );
    assert_eq!(mgr.workspace_live_bytes(worker_b), Some(0));
}

#[test]
fn contention_and_semantic_vs_virtual_pointer_dispatch_benchmark() {
    let prompt = "Continuous human typing while two concurrent agent workers run isolated tasks.";
    let report = measure_contention_and_dispatch(prompt, 24);

    assert_eq!(report.schema_version, AGENT_WORKSPACES_SCHEMA);
    assert_eq!(report.human_keystrokes_typed, prompt.chars().count());
    assert_eq!(report.human_editor_text, prompt);
    assert_eq!(report.concurrent_agent_workers, 2);
    assert_eq!(report.agent_operations_completed, 48);
    assert_eq!(report.stolen_focus_count, 0);
    assert_eq!(report.misplaced_keystrokes, 0);
    assert_eq!(report.clipboard_crossovers, 0);

    assert!(report.human_avg_input_latency_us > 0 && report.human_max_input_latency_us < 500);
    assert!(report.avg_frame_time_us > 0 && report.max_frame_time_us < 2_000);
    assert!(report.stop_responsiveness_us > 0 && report.stop_responsiveness_us < 1_000);
    assert!(report.allocated_bytes > 0);
    assert_eq!(report.reclaimed_bytes, report.allocated_bytes);
    assert_eq!(report.reclaim_ratio_pct, 100);

    assert_eq!(
        report.semantic_dispatch.mode,
        InputDispatchMode::SemanticActionDefault
    );
    assert_eq!(
        report.virtual_pointer_dispatch.mode,
        InputDispatchMode::SurfaceScopedVirtualPointer
    );
    assert_eq!(
        (
            report.semantic_dispatch.operations,
            report.virtual_pointer_dispatch.operations
        ),
        (24, 24)
    );
    assert!(report.semantic_is_lower_overhead);
    assert!(
        report.semantic_dispatch.avg_frame_time_us
            < report.virtual_pointer_dispatch.avg_frame_time_us
    );
    assert!(
        report.semantic_dispatch.avg_input_latency_us
            < report.virtual_pointer_dispatch.avg_input_latency_us
    );
}
