// SPDX-License-Identifier: Apache-2.0
//! Comprehensive unit tests for the Aurora Forge **Agents** app (`/bin/approvals.elf`)
//! covering all 4 tabs (`Changes`, `Runs`, `Permissions`, `History`), Dark & Light themes,
//! `800x600` & `960x640` layouts, scrollable diffs, isolated runs, exact-content approvals,
//! full scrollable approval content (`P1 #6`), submitted-only digest-pinned merges (`P1 #4`),
//! compositor Trusted System Prompt gating (`P1 #8`), chained audit verification, session
//! pause/staged-stop, and strict `InputOrigin` checks.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;

use rustic_sdk::rbus::{RBusError, Value};
use rustic_sdk::ui_kit::ThemePalette;

use super::tests_mock::{
    MockAgentsBus, MockEvent, MockTicket, MockTrustedPoll, assert_scene_valid,
};
use super::*;

#[test]
fn all_four_tabs_render_cleanly_in_dark_and_light_across_800x600_and_960x640() {
    for dark in [true, false] {
        let theme_str = if dark { "dark" } else { "light" };
        let expected_bg = if dark {
            ThemePalette::dark().bg_window
        } else {
            ThemePalette::light().bg_window
        };
        for (cw, ch) in [
            (480u64, 360u64),
            (800u64, 600u64),
            (960u64, 640u64),
            (1920u64, 1080u64),
        ] {
            let resize_arg = format!("{cw}x{ch}");
            let tab_sequences: [&[u64]; 6] = [
                &[NODE_TAB_CHANGES],
                &[NODE_TAB_CHANGES, NODE_MISSION_REQUEST_CHANGES],
                &[NODE_TAB_RUNS],
                &[NODE_TAB_PERMISSIONS],
                &[NODE_TAB_PERMISSIONS, NODE_PERM_SUB_POLICY],
                &[NODE_TAB_HISTORY, NODE_AUDIT_VERIFY],
            ];
            for seq in tab_sequences {
                let mut evs = VecDeque::new();
                evs.push_back(MockEvent::hw(0, "resize", &resize_arg));
                for &nid in seq {
                    evs.push_back(MockEvent::hw(nid, "click", ""));
                }
                evs.push_back(MockEvent::hw(0, "close", ""));
                let mut bus = MockAgentsBus::new(evs);
                bus.shell_config = Some(Value::Map(vec![
                    (String::from("theme"), Value::Str(String::from(theme_str))),
                    (String::from("accent"), Value::Str(String::from("ember"))),
                ]));
                let cfg = GuardConfig::parse("").unwrap();
                execute(&cfg, &mut bus).unwrap();
                assert_eq!(bus.opened_title, "Agents");
                assert_eq!(
                    bus.last_scene_cmds[0].get("color").and_then(Value::as_u64),
                    Some(u64::from(expected_bg))
                );
                assert_scene_valid(
                    &bus.last_scene_nodes,
                    &bus.last_scene_cmds,
                    bus.last_scene_wire_bytes,
                    cw,
                    ch,
                );
            }
        }
    }
}

#[test]
fn scrollable_diff_navigation_clamping_multi_hunk_and_wheel_keys() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "800x600"),
        MockEvent::hw(NODE_DIFF_PAGE_DOWN, "click", ""),
        MockEvent::hw(NODE_DIFF_PAGE_DOWN, "click", ""),
        MockEvent::hw(NODE_DIFF_SCROLL_DOWN, "click", ""),
        MockEvent::hw(0, "scroll", "-1"),
        MockEvent::hw(0, "key", "End"),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    // Scrolled all the way to the bottom hunk (lines 34-36 must now be rendered!).
    let text = bus.rendered_text();
    assert!(
        text.contains("new_line_35_hunk();"),
        "expected bottom diff hunk rendered after scrolling, got: {text}"
    );

    // Now test scrolling back to top and clamping at 0, then switching to file 2.
    let mut bus2 = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "800x600"),
        MockEvent::hw(NODE_DIFF_PAGE_DOWN, "click", ""),
        MockEvent::hw(NODE_DIFF_SCROLL_UP, "click", ""),
        MockEvent::hw(NODE_DIFF_PAGE_UP, "click", ""),
        MockEvent::hw(NODE_DIFF_PAGE_UP, "click", ""), // clamps cleanly at 0
        MockEvent::hw(0, "scroll", "1"),               // wheel up clamps at 0
        MockEvent::hw(NODE_DIFF_NEXT_FILE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut bus2).unwrap();
    let summary = bus2.node_text("diff_view_summary");
    assert!(
        summary.contains("/work/tienda/test.js"),
        "expected switched file in diff_view_summary, got: {summary}"
    );
    assert!(
        summary.contains("(row 1/1)"),
        "expected scroll offset reset on file switch, got: {summary}"
    );
}

#[test]
fn changes_tab_request_changes_presets_refresh_submit_merge_and_abandon() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_REQUEST_CHANGES, "click", ""),
        MockEvent::hw(NODE_FEEDBACK_PRESET_BASE + 1, "click", ""),
        MockEvent::hw(NODE_FEEDBACK_INPUT, "set_value", "Add negative price test"),
        MockEvent::hw(NODE_MISSION_SEND_CHANGES, "click", ""),
        MockEvent::hw(NODE_MISSION_REFRESH_ACTIVE, "click", ""),
        MockEvent::hw(NODE_MISSION_SUBMIT_ACTIVE, "click", ""),
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(NODE_MISSION_UNDO_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 5);
    assert_eq!(
        bus.calls,
        vec![
            (
                String::from("mission"),
                String::from("request_changes"),
                String::from("1:Add negative price test")
            ),
            (
                String::from("mission"),
                String::from("refresh"),
                String::from("1")
            ),
            (
                String::from("mission"),
                String::from("submit"),
                String::from("1")
            ),
            (
                String::from("ui"),
                String::from("trusted_prompt_show"),
                String::from("1:Approve & Merge Mission #1")
            ),
            (
                String::from("mission"),
                String::from("merge"),
                String::from("1:sealeddigest00001111222233334444")
            ),
            (
                String::from("mission"),
                String::from("undo"),
                String::from("1")
            ),
        ]
    );

    // Abandon flow
    let mut bus2 = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_ABANDON_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let report2 = execute(&cfg, &mut bus2).unwrap();
    assert_eq!(report2.decisions, 1);
    assert!(
        bus2.calls
            .iter()
            .any(|(s, a, _)| s == "mission" && a == "abandon")
    );
}

#[test]
fn runs_tab_loads_list_fetches_output_scrolls_cancels_and_toggles_filter() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_RUNS, "click", ""),
        MockEvent::hw(NODE_RUN_FILTER_TOGGLE, "click", ""),
        MockEvent::hw(NODE_RUN_SELECT_BASE, "click", ""),
        MockEvent::hw(NODE_RUN_OUT_PGDN, "click", ""),
        MockEvent::hw(NODE_RUN_CANCEL_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 1);
    assert!(
        bus.run_list_filters.contains(&Some(1)) && bus.run_list_filters.contains(&None),
        "expected both mission-filtered and all-missions run.list queries, got: {:?}",
        bus.run_list_filters
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "run" && a == "cancel" && arg == "11")
    );
    let text = bus.rendered_text();
    assert!(
        text.contains("TRUNCATED"),
        "expected TRUNCATED tag in Runs tab: {text}"
    );
    assert!(
        text.contains("test line 24: PASS") || text.contains("test line 20: PASS"),
        "expected scrolled run output lines rendered: {text}"
    );
}

#[test]
fn permissions_tab_exact_content_pending_first_paging_decisions_and_guard_subtabs() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_NEXT, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_MISSION, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::hw(NODE_PERM_SUB_POLICY, "click", ""),
        MockEvent::hw(NODE_POLICY_RELOAD, "click", ""),
        MockEvent::hw(NODE_PERM_SUB_FIREWALL, "click", ""),
        MockEvent::hw(NODE_FW_ALLOW_BASE, "click", ""),
        MockEvent::hw(NODE_PERM_SUB_GRANTS, "click", ""),
        MockEvent::hw(NODE_REVOKE_BASE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    // 4 closed tickets BEFORE 2 pending tickets (#7 and #8) to verify pending-first sort!
    bus.approval_tickets = vec![
        MockTicket {
            id: 1,
            state: "consumed",
            short_code: "000001",
            resource: String::from("/work/old1.txt"),
            preview: String::from("old"),
            full_content: None,
            content_truncated: false,
            reason: None,
            precondition: None,
            mission_id: None,
        },
        MockTicket {
            id: 2,
            state: "denied",
            short_code: "000002",
            resource: String::from("/work/old2.txt"),
            preview: String::from("old"),
            full_content: None,
            content_truncated: false,
            reason: None,
            precondition: None,
            mission_id: None,
        },
        MockTicket {
            id: 7,
            state: "pending",
            short_code: "cafe07",
            resource: String::from("https://registry.rustic.test/pkg"),
            preview: String::from("GET https://registry.rustic.test/pkg"),
            full_content: None,
            content_truncated: false,
            reason: Some(String::from("Download package metadata")),
            precondition: Some(String::from("/work/tienda/pkg.json gen=2")),
            mission_id: Some(1),
        },
        MockTicket {
            id: 8,
            state: "pending",
            short_code: "beef08",
            resource: String::from("/work/release.txt"),
            preview: String::from("write /work/release.txt (120 bytes)"),
            full_content: None,
            content_truncated: false,
            reason: Some(String::from("Write release note")),
            precondition: Some(String::from("/work/release.txt gen=0")),
            mission_id: Some(1),
        },
    ];
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 5);
    assert_eq!(bus.trusted_prompts_shown.len(), 2);
    // Paging +1 selected pending ticket #8 -> For Mission bound to mission 1 with code beef08.
    assert!(bus.calls.iter().any(|(s, a, arg)| {
        s == "approval" && a == "approve" && arg == "8:for_mission:1:beef08"
    }));
    // Next Approve Once approved pending ticket #7 with code cafe07.
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| { s == "approval" && a == "approve" && arg == "7:once:0:cafe07" })
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, _)| s == "agent" && a == "policy_reload")
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "net" && a == "set_app_policy" && arg == "mcp:allow_web")
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "audit" && a == "revoke_pid" && arg == "42")
    );

    // Verify UNTRUSTED AGENT RATIONALE box and short code are rendered when viewing a pending ticket.
    let mut inspect_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut inspect_bus).unwrap();
    let rendered = inspect_bus.rendered_text();
    assert!(
        rendered.contains("UNTRUSTED AGENT RATIONALE"),
        "expected untrusted rationale warning box, got: {rendered}"
    );
    assert!(
        rendered.contains("CODE a1b2c3"),
        "expected 6-char short_code badge, got: {rendered}"
    );
    assert!(
        rendered.contains("Fetch live discount rates"),
        "expected agent rationale text, got: {rendered}"
    );
}

#[test]
fn history_tab_audit_verify_verified_vs_tampered_and_mission_undo() {
    let cfg = GuardConfig::parse("").unwrap();

    // 1. Clean verified chain + 1-click Undo on merged mission #2 + snap diff & rollback.
    let mut ok_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_HISTORY, "click", ""),
        MockEvent::hw(NODE_AUDIT_VERIFY, "click", ""),
        MockEvent::hw(NODE_HISTORY_UNDO_BASE, "click", ""),
        MockEvent::hw(NODE_DIFF_BASE, "click", ""),
        MockEvent::hw(NODE_ROLLBACK_BASE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let report = execute(&cfg, &mut ok_bus).unwrap();
    assert_eq!(report.decisions, 2);
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, arg)| s == "mission" && a == "undo" && arg == "2")
    );
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, arg)| s == "snap" && a == "rollback" && arg == "ai-pre-1")
    );
    assert!(
        ok_bus
            .node_text("audit_verify_status")
            .contains("Chain Verified"),
        "expected Chain Verified status, got: {}",
        ok_bus.node_text("audit_verify_status")
    );

    // 2. Tampered / rollback detected chain displays crisp red alert pill.
    let mut bad_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_HISTORY, "click", ""),
        MockEvent::hw(NODE_AUDIT_VERIFY, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    bad_bus.audit_verify_ok = false;
    bad_bus.audit_tampered_seq = Some(19);
    execute(&cfg, &mut bad_bus).unwrap();
    assert!(
        bad_bus
            .node_text("audit_verify_status")
            .contains("Tamper / Rollback Detected"),
        "expected Tamper / Rollback Detected status, got: {}",
        bad_bus.node_text("audit_verify_status")
    );
}

#[test]
fn session_pause_and_staged_stop_show_live_feedback_stages() {
    let cfg = GuardConfig::parse("").unwrap();

    // Pause active session -> suspends mission #1 and displays Paused badge;
    // then Stop session with a pending run -> shows TerminatingRuns stage!
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(NODE_SESSION_SELECT_BASE, "click", ""),
        MockEvent::hw(NODE_SESSION_PAUSE, "click", ""),
        MockEvent::hw(NODE_SESSION_STOP, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    bus.session_pending_runs = vec![11];
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 2);
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "mission" && a == "suspend" && arg == "1")
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "agent" && a == "session_stop" && arg == "1")
    );
    assert!(
        bus.node_text("session_stop_stage")
            .contains("TerminatingRuns"),
        "expected TerminatingRuns staged-stop display, got: {}",
        bus.node_text("session_stop_stage")
    );

    // Stop with 0 pending runs reaches Stopped cleanly.
    let mut stop_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_SESSION_STOP, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut stop_bus).unwrap();
    assert!(
        stop_bus.node_text("session_stop_stage").contains("Stopped"),
        "expected Stopped stage display, got: {}",
        stop_bus.node_text("session_stop_stage")
    );
}

#[test]
fn strict_input_origin_rejects_synthetic_clicks_on_every_decision_button_and_accepts_hardware() {
    let cfg = GuardConfig::parse("").unwrap();
    let privileged_nodes = [
        NODE_SESSION_PAUSE,
        NODE_SESSION_STOP,
        NODE_MISSION_MERGE_ACTIVE,
        NODE_MISSION_SUBMIT_ACTIVE,
        NODE_MISSION_REQUEST_CHANGES,
        NODE_MISSION_SEND_CHANGES,
        NODE_MISSION_REFRESH_ACTIVE,
        NODE_MISSION_UNDO_ACTIVE,
        NODE_MISSION_ABANDON_ACTIVE,
        NODE_MISSION_RESUME_ACTIVE,
        NODE_RUN_CANCEL_ACTIVE,
        NODE_RUN_CANCEL_BASE,
        NODE_APPROVAL_APPROVE_ONCE,
        NODE_APPROVAL_APPROVE_MISSION,
        NODE_APPROVAL_DENY,
        NODE_APPROVE_BASE,
        NODE_DENY_BASE,
        NODE_POLICY_RELOAD,
        NODE_REVOKE_BASE,
        NODE_FW_ALLOW_BASE,
        NODE_FW_DENY_BASE,
        NODE_HISTORY_UNDO_BASE,
        NODE_ROLLBACK_BASE,
    ];

    // 1. Non-admin InputOrigin::Synthetic MUST be rejected on EVERY single decision button!
    let mut events: VecDeque<MockEvent> = privileged_nodes
        .iter()
        .map(|&nid| MockEvent::syn(nid, "click", "", false))
        .collect();
    events.push_back(MockEvent::syn(
        NODE_FEEDBACK_INPUT,
        "submit",
        "spoofed",
        false,
    ));
    events.push_back(MockEvent::hw(0, "close", ""));

    let mut blocked_bus = MockAgentsBus::new(events);
    let rep_blocked = execute(&cfg, &mut blocked_bus).unwrap();
    assert_eq!(rep_blocked.decisions, 0);
    assert!(
        blocked_bus.calls.is_empty(),
        "non-admin synthetic clicks must never execute privileged RBus calls, got: {:?}",
        blocked_bus.calls
    );
    assert!(
        blocked_bus
            .node_text("status")
            .contains("Rejected non-hardware synthetic click"),
        "expected synthetic click rejection status, got: {}",
        blocked_bus.node_text("status")
    );

    // 2. Real InputOrigin::Hardware and broker-verified admin synthetic clicks succeed cleanly.
    let mut ok_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::syn(NODE_SESSION_STOP, "click", "", true),
        MockEvent::hw(0, "close", ""),
    ]);
    let rep_ok = execute(&cfg, &mut ok_bus).unwrap();
    assert_eq!(rep_ok.decisions, 2);
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "approval" && a == "approve")
    );
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "agent" && a == "session_stop")
    );
}

#[test]
fn p1_4_open_mission_hides_approve_merge_and_exposes_submit_for_review() {
    let cfg = GuardConfig::parse("").unwrap();

    // 1. Open mission MUST NOT expose `Approve & Merge` and MUST expose `Submit for Review`.
    let mut open_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        // Even a direct click targeting NODE_MISSION_MERGE_ACTIVE on an Open mission MUST fail closed.
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    open_bus.mission_state = String::from("open");
    open_bus.mission_digest.clear();
    let rep = execute(&cfg, &mut open_bus).unwrap();
    assert_eq!(rep.decisions, 0);
    assert!(
        !open_bus.has_node("mission_merge_active"),
        "Open mission must NOT render Approve & Merge button"
    );
    assert!(
        open_bus.has_node("mission_submit_active"),
        "Open mission must render Submit for Review button"
    );
    assert!(open_bus.has_node("mission_refresh_active"));
    assert!(open_bus.has_node("mission_abandon_active"));
    assert!(
        open_bus.trusted_prompts_shown.is_empty() && open_bus.calls.is_empty(),
        "Open mission merge attempt must trigger zero trusted prompt or merge calls, got: {:?}",
        open_bus.calls
    );

    // 2. Clicking Submit for Review transitions mission to Submitted and enables Approve & Merge
    //    using the exact `active_diff.review_digest`.
    let mut submit_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_MISSION_SUBMIT_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    submit_bus.mission_state = String::from("open");
    submit_bus.mission_digest.clear();
    let rep_sub = execute(&cfg, &mut submit_bus).unwrap();
    assert_eq!(rep_sub.decisions, 1);
    assert!(
        submit_bus
            .calls
            .iter()
            .any(|(s, a, arg)| s == "mission" && a == "submit" && arg == "1")
    );
    assert!(
        submit_bus.has_node("mission_merge_active"),
        "Submitted mission with loaded diff and review_digest must expose Approve & Merge"
    );
}

#[test]
fn p1_4_merge_uses_exact_active_diff_digest_and_refresh_invalidates_stale_diff() {
    let cfg = GuardConfig::parse("").unwrap();

    // 1. Exact digest from `active_diff` is always passed as `expected_review_digest`.
    let mut exact_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    exact_bus.mission_digest = String::from("11112222333344445555666677778888");
    let rep = execute(&cfg, &mut exact_bus).unwrap();
    assert_eq!(rep.decisions, 1);
    assert!(exact_bus.calls.iter().any(|(s, a, arg)| {
        s == "mission" && a == "merge" && arg == "1:11112222333344445555666677778888"
    }));

    // 2. When mission's review_digest changes on Refresh, `active_diff` re-fetches cleanly and
    //    Approve & Merge passes the NEW digest (NEVER the stale digest!).
    let mut refresh_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_REFRESH, "click", ""),
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    refresh_bus.mission_digest = String::from("olddigest000000000000000000000001");
    refresh_bus.mutate_digest_on_refresh = Some(String::from("newdigest999999999999999999999999"));
    let rep_ref = execute(&cfg, &mut refresh_bus).unwrap();
    assert_eq!(rep_ref.decisions, 1);
    assert!(
        refresh_bus.mission_diff_calls >= 2,
        "Refresh must re-fetch mission.diff when digest changes"
    );
    assert!(
        refresh_bus.calls.iter().any(|(s, a, arg)| {
            s == "mission" && a == "merge" && arg == "1:newdigest999999999999999999999999"
        }),
        "Merge must send fresh expected_review_digest, got: {:?}",
        refresh_bus.calls
    );

    // 3. If mission's digest changes on Refresh AND re-fetching diff fails, the stale diff MUST
    //    be invalidated so Approve & Merge is hidden and blocked with ZERO merge call!
    let mut stale_fail_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    stale_fail_bus.mission_digest = String::from("listdigestaaaaaaaaaaaaaaaaaaaaaa");
    stale_fail_bus.mission_diff_digest_override =
        Some(String::from("stalediffbbbbbbbbbbbbbbbbbbbbbbb"));
    let rep_stale = execute(&cfg, &mut stale_fail_bus).unwrap();
    assert_eq!(rep_stale.decisions, 0);
    assert!(
        !stale_fail_bus.has_node("mission_merge_active"),
        "Stale diff whose digest mismatches mission list must NOT expose Approve & Merge"
    );
    assert!(
        !stale_fail_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "mission" && a == "merge"),
        "Stale diff must NEVER execute mission.merge, got: {:?}",
        stale_fail_bus.calls
    );

    // 4. Direct GuardState check: if digest changes on refresh and mission.diff fails, active_diff
    //    is invalidated immediately (`None`) so stale diff cannot be merged.
    let mut inv_bus = MockAgentsBus::new([]);
    inv_bus.mission_digest = String::from("digestv1000000000000000000000001");
    let mut st = state::GuardState::new(960, 640);
    st.refresh(&mut inv_bus);
    assert_eq!(
        st.active_diff.as_ref().map(|d| d.review_digest.as_str()),
        Some("digestv1000000000000000000000001")
    );
    inv_bus.mission_digest = String::from("digestv2000000000000000000000002");
    inv_bus.mission_diff_fail = true;
    st.refresh(&mut inv_bus);
    assert!(
        st.active_diff.is_none(),
        "stale active_diff must be invalidated when digest changes and diff reload fails"
    );
    st.merge_mission(1, &mut inv_bus);
    assert!(
        !inv_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "mission" && a == "merge"),
        "invalidated diff must never execute mission.merge"
    );
}

#[test]
fn p1_8_trusted_system_prompt_gates_approvals_and_merges_and_blocks_until_allow() {
    let cfg = GuardConfig::parse("").unwrap();

    // 1. Approve Once: 2 Pending polls before Allow -> zero approval execution while Pending,
    //    status shows "Awaiting Trusted System Prompt confirmation...", executes ONLY on Allow!
    let mut approve_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    approve_bus.trusted_prompt_polls = VecDeque::from([
        MockTrustedPoll::Pending,
        MockTrustedPoll::Pending,
        MockTrustedPoll::Allow,
    ]);
    let rep = execute(&cfg, &mut approve_bus).unwrap();
    assert_eq!(rep.decisions, 1);
    assert_eq!(approve_bus.trusted_prompts_shown.len(), 1);
    assert_eq!(approve_bus.trusted_poll_calls, 3);
    assert_eq!(
        approve_bus.observed_status_during_pending_prompt.as_deref(),
        Some("Awaiting Trusted System Prompt confirmation...")
    );
    assert_eq!(
        approve_bus.observed_exec_calls_during_pending_prompt, 0,
        "approval.approve MUST NOT execute while Trusted System Prompt is still Pending"
    );
    let shown = &approve_bus.trusted_prompts_shown[0];
    assert_eq!(shown.digest_short, "a1b2c3");
    assert!(
        shown
            .action_summary
            .contains("https://api.example.test/v1/rates")
    );
    assert_eq!(
        shown.agent_reason.as_deref(),
        Some("Fetch live discount rates for unit test")
    );
    let show_idx = approve_bus
        .calls
        .iter()
        .position(|(s, a, _)| s == "ui" && a == "trusted_prompt_show")
        .unwrap();
    let exec_idx = approve_bus
        .calls
        .iter()
        .position(|(s, a, _)| s == "approval" && a == "approve")
        .unwrap();
    assert!(
        show_idx < exec_idx,
        "ui.trusted_prompt_show must precede approval.approve"
    );

    // 2. Approve & Merge: 2 Pending polls before Allow -> zero mission.merge while Pending,
    //    carries review_digest in prompt, executes mission.merge ONLY after Allow!
    let mut merge_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    merge_bus.trusted_prompt_polls = VecDeque::from([
        MockTrustedPoll::Pending,
        MockTrustedPoll::Pending,
        MockTrustedPoll::Allow,
    ]);
    let rep_m = execute(&cfg, &mut merge_bus).unwrap();
    assert_eq!(rep_m.decisions, 1);
    assert_eq!(merge_bus.trusted_prompts_shown.len(), 1);
    assert_eq!(merge_bus.trusted_poll_calls, 3);
    assert_eq!(merge_bus.observed_exec_calls_during_pending_prompt, 0);
    assert_eq!(
        merge_bus.trusted_prompts_shown[0].digest_short,
        "abcdef123456"
    );
    assert!(
        merge_bus.trusted_prompts_shown[0]
            .detail_lines
            .iter()
            .any(|l| l.contains("abcdef1234567890fedcba0987654321"))
    );
    assert!(merge_bus.calls.iter().any(|(s, a, arg)| s == "mission"
        && a == "merge"
        && arg == "1:abcdef1234567890fedcba0987654321"));
}

#[test]
fn p1_8_trusted_system_prompt_deny_dismiss_or_unavailable_aborts_with_zero_execution() {
    let cfg = GuardConfig::parse("").unwrap();

    // 1. Deny on Approve Once, Dismissed on For Mission, Deny on Approve & Merge,
    //    and Poll Error on Allow row -> ZERO execs!
    let mut deny_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_MISSION, "click", ""),
        MockEvent::hw(NODE_APPROVE_BASE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    deny_bus.trusted_prompt_polls = VecDeque::from([
        MockTrustedPoll::Deny,
        MockTrustedPoll::Denied,
        MockTrustedPoll::Dismissed,
        MockTrustedPoll::Error(RBusError::Io),
    ]);
    let rep = execute(&cfg, &mut deny_bus).unwrap();
    assert_eq!(rep.decisions, 0);
    assert_eq!(deny_bus.trusted_prompts_shown.len(), 4);
    assert!(
        !deny_bus.calls.iter().any(|(s, a, _)| {
            (s == "approval" && a == "approve") || (s == "mission" && a == "merge")
        }),
        "Denied/dismissed Trusted Prompts must abort with ZERO execution, got: {:?}",
        deny_bus.calls
    );

    // 2. Missing/headless compositor (`NotFound` / `Unsupported` from `ui.trusted_prompt_show`)
    //    MUST fail closed (NEVER silently bypass Trusted System Prompt!).
    for err in [RBusError::NotFound, RBusError::Unsupported] {
        let mut headless_bus = MockAgentsBus::new([
            MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
            MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
            MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
            MockEvent::hw(NODE_APPROVAL_APPROVE_MISSION, "click", ""),
            MockEvent::hw(0, "close", ""),
        ]);
        headless_bus.trusted_prompt_show_error = Some(err);
        let rep_h = execute(&cfg, &mut headless_bus).unwrap();
        assert_eq!(rep_h.decisions, 0);
        assert!(
            !headless_bus.calls.iter().any(|(s, a, _)| {
                (s == "approval" && a == "approve") || (s == "mission" && a == "merge")
            }),
            "Trusted Prompt error ({err:?}) must fail closed with ZERO execution"
        );
        assert!(
            headless_bus
                .node_text("status")
                .contains("Trusted System Prompt unavailable"),
            "expected fail-closed status, got: {}",
            headless_bus.node_text("status")
        );
    }
}

#[test]
fn p1_6_permissions_inspector_displays_full_scrollable_approval_content() {
    let cfg = GuardConfig::parse("").unwrap();

    let mut long_payload = String::new();
    for line_no in 1..=14 {
        long_payload.push_str(&format!(
            "line {line_no:02}: write payload segment padding beyond 120 bytes check\n"
        ));
    }
    long_payload.push_str("TAIL_SENTINEL_LINE_15_BEYOND_120_CHARS");
    assert!(long_payload.len() > 600);

    let make_bus = |events: Vec<MockEvent>| {
        let mut bus = MockAgentsBus::new(events);
        bus.approval_tickets = vec![MockTicket {
            id: 9,
            state: "pending",
            short_code: "f00d09",
            resource: String::from("/work/deploy.sh"),
            preview: String::from("write /work/deploy.sh [truncated 120-char preview only]"),
            full_content: Some(long_payload.clone()),
            content_truncated: false,
            reason: Some(String::from("Update deploy script")),
            precondition: Some(String::from("/work/deploy.sh gen=2")),
            mission_id: Some(1),
        }];
        bus
    };

    // 1. Initial Permissions view renders top of full_content (NOT the truncated 120-char preview)
    //    and exposes Up/Down scroll controls.
    let mut top_bus = make_bus(vec![
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut top_bus).unwrap();
    assert!(top_bus.has_node("approval_content_up"));
    assert!(top_bus.has_node("approval_content_down"));
    assert_scene_valid(
        &top_bus.last_scene_nodes,
        &top_bus.last_scene_cmds,
        top_bus.last_scene_wire_bytes,
        960,
        640,
    );
    let top_view = top_bus.node_text("approval_content_view");
    assert!(
        top_view.contains("line 01:"),
        "expected top of full_content in approval_content_view, got: {top_view}"
    );

    // 2. Clicking Down scroll controls advances through the full content until the tail sentinel
    //    well past 120 chars is clearly visible!
    let mut scroll_events = vec![
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
    ];
    for _ in 0..20 {
        scroll_events.push(MockEvent::hw(NODE_APPROVAL_CONTENT_DOWN, "click", ""));
    }
    scroll_events.push(MockEvent::hw(0, "close", ""));
    let mut bottom_bus = make_bus(scroll_events);
    execute(&cfg, &mut bottom_bus).unwrap();
    let bottom_view = bottom_bus.node_text("approval_content_view");
    let bottom_rendered = bottom_bus.rendered_text();
    assert!(
        bottom_view.contains("TAIL_SENTINEL_LINE_15_BEYOND_120_CHARS")
            && bottom_rendered.contains("TAIL_SENTINEL_LINE_15_BEYOND_120_CHARS"),
        "scrolling Down must reveal full content past 120 chars; view={bottom_view}"
    );

    // 3. Scrolling back Up returns to line 01 cleanly and clamps at 0.
    let mut back_events = vec![
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(0, "key", "PageDown"),
        MockEvent::hw(0, "key", "PageDown"),
        MockEvent::hw(0, "scroll", "-1"),
    ];
    for _ in 0..25 {
        back_events.push(MockEvent::hw(NODE_APPROVAL_CONTENT_UP, "click", ""));
    }
    back_events.push(MockEvent::hw(0, "close", ""));
    let mut back_bus = make_bus(back_events);
    execute(&cfg, &mut back_bus).unwrap();
    assert!(
        back_bus
            .node_text("approval_content_view")
            .contains("line 01:"),
        "scrolling Up must clamp cleanly back at line 01, got: {}",
        back_bus.node_text("approval_content_view")
    );
}

fn build_sized_approval_payload(total_bytes: usize, head_tag: &str, tail_tag: &str) -> String {
    let mut payload = String::with_capacity(total_bytes);
    payload.push_str(head_tag);
    payload.push('\n');
    let suffix_len = tail_tag.len() + 1;
    let body_target = total_bytes.saturating_sub(suffix_len);
    let mut line_no = 1usize;
    while payload.len() < body_target {
        let chunk = format!("seg {line_no:04}: payload inspection padding line abcdefghij\n");
        let rem = body_target - payload.len();
        if chunk.len() <= rem {
            payload.push_str(&chunk);
        } else {
            payload.push_str(&chunk[..rem]);
        }
        line_no += 1;
    }
    payload.push('\n');
    payload.push_str(tail_tag);
    assert_eq!(payload.len(), total_bytes);
    payload
}

#[test]
fn p2_4_truncated_approval_blocks_approve_until_load_more_completes() {
    let cfg = GuardConfig::parse("").unwrap();
    let payload_12k =
        build_sized_approval_payload(12_000, "CHUNK1_HEAD_SENTINEL", "CHUNK2_TAIL_SENTINEL_12K");

    let make_12k_ticket = || MockTicket {
        id: 10,
        state: "pending",
        short_code: "12c0de",
        resource: String::from("/work/big_script.sh"),
        preview: String::from("write /work/big_script.sh (12000 bytes)"),
        full_content: Some(payload_12k.clone()),
        content_truncated: false,
        reason: Some(String::from("Update multi-stage release script")),
        precondition: Some(String::from("/work/big_script.sh gen=1")),
        mission_id: Some(1),
    };

    // 1. Truncated approval (`content_bytes=12000`, `next_offset=8192`, `truncated=true`) MUST
    //    refuse Approve Once, For Mission, AND row Allow with 0 Trusted Prompt / approve calls!
    for (cw, ch) in [(480u64, 360u64), (800u64, 600u64), (960u64, 640u64)] {
        let resize_arg = format!("{cw}x{ch}");
        let mut blocked_bus = MockAgentsBus::new([
            MockEvent::hw(0, "resize", &resize_arg),
            MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
            MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
            MockEvent::hw(NODE_APPROVAL_APPROVE_MISSION, "click", ""),
            MockEvent::hw(NODE_APPROVE_BASE, "click", ""),
            MockEvent::hw(0, "close", ""),
        ]);
        blocked_bus.approval_tickets = vec![make_12k_ticket()];
        let rep = execute(&cfg, &mut blocked_bus).unwrap();
        assert_eq!(rep.decisions, 0);
        assert!(
            blocked_bus.trusted_prompts_shown.is_empty(),
            "truncated approval MUST NOT open Trusted System Prompt"
        );
        assert!(
            !blocked_bus
                .calls
                .iter()
                .any(|(s, a, _)| s == "approval" && a == "approve"),
            "truncated approval MUST NOT call approval.approve, got: {:?}",
            blocked_bus.calls
        );
        assert!(
            blocked_bus.approval_show_calls.contains(&(10, 0, 8_192)),
            "expected initial approval.show(10, 0, 8192), got: {:?}",
            blocked_bus.approval_show_calls
        );
        assert!(
            blocked_bus.has_node("approval_load_more"),
            "truncated approval must render Load More button in {cw}x{ch}"
        );
        assert!(
            !blocked_bus.has_node("approve_once_10") && !blocked_bus.has_node("approve_mission_10"),
            "Approve Once / For Mission buttons must stay hidden while truncated"
        );
        assert_eq!(
            blocked_bus.node_text("status"),
            "Load full approval content before approving (payload truncated)"
        );
        if cw >= 800 {
            assert!(
                blocked_bus
                    .rendered_text()
                    .contains("TRUNCATED - Click Load More before approving"),
                "expected clear truncated warning hint, got: {}",
                blocked_bus.rendered_text()
            );
        }
        assert_scene_valid(
            &blocked_bus.last_scene_nodes,
            &blocked_bus.last_scene_cmds,
            blocked_bus.last_scene_wire_bytes,
            cw,
            ch,
        );
    }

    // 2. Clicking Load More fetches `offset=8192, max_bytes=8192`, appends the second chunk,
    //    clears `truncated=false`, reveals the tail sentinel on scroll, and exposes Approve Once!
    let mut inspect_events = vec![
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_LOAD_MORE, "click", ""),
    ];
    for _ in 0..80 {
        inspect_events.push(MockEvent::hw(0, "key", "PageDown"));
    }
    inspect_events.push(MockEvent::hw(0, "close", ""));
    let mut inspect_bus = MockAgentsBus::new(inspect_events);
    inspect_bus.approval_tickets = vec![make_12k_ticket()];
    execute(&cfg, &mut inspect_bus).unwrap();
    assert!(
        inspect_bus.approval_show_calls.contains(&(10, 0, 8_192))
            && inspect_bus
                .approval_show_calls
                .contains(&(10, 8_192, 8_192)),
        "Load More must fetch offset=8192 max_bytes=8192, got: {:?}",
        inspect_bus.approval_show_calls
    );
    assert!(
        !inspect_bus.has_node("approval_load_more"),
        "Load More button must hide once full payload is loaded"
    );
    assert!(
        inspect_bus.has_node("approve_once_10") && inspect_bus.has_node("approve_mission_10"),
        "Approve Once and For Mission must appear once truncated=false"
    );
    assert!(
        inspect_bus
            .node_text("approval_content_view")
            .contains("CHUNK2_TAIL_SENTINEL_12K"),
        "appended chunk 2 tail must be inspectable after Load More, got: {}",
        inspect_bus.node_text("approval_content_view")
    );
    assert_scene_valid(
        &inspect_bus.last_scene_nodes,
        &inspect_bus.last_scene_cmds,
        inspect_bus.last_scene_wire_bytes,
        960,
        640,
    );

    // 3. After Load More clears `truncated=false`, Approve Once opens Trusted System Prompt
    //    and approves cleanly!
    let mut approve_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_LOAD_MORE, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    approve_bus.approval_tickets = vec![make_12k_ticket()];
    let rep_ok = execute(&cfg, &mut approve_bus).unwrap();
    assert_eq!(rep_ok.decisions, 1);
    assert_eq!(approve_bus.trusted_prompts_shown.len(), 1);
    assert!(
        approve_bus
            .approval_show_calls
            .contains(&(10, 8_192, 8_192))
    );
    assert!(
        approve_bus
            .calls
            .iter()
            .any(|(s, a, arg)| { s == "approval" && a == "approve" && arg == "10:once:0:12c0de" })
    );
}

#[test]
fn p2_4_row_allow_fetches_show_first_and_256k_cap_and_refresh_safety() {
    let cfg = GuardConfig::parse("").unwrap();
    let payload_12k = build_sized_approval_payload(12_000, "UNSEL_CHUNK1", "UNSEL_CHUNK2_TAIL");

    let short_ticket = |id: u64, code: &'static str| MockTicket {
        id,
        state: "pending",
        short_code: code,
        resource: String::from("/work/welcome.txt"),
        preview: String::from("write /work/welcome.txt short M14 payload"),
        full_content: None,
        content_truncated: false,
        reason: Some(String::from("Short edit")),
        precondition: None,
        mission_id: Some(1),
    };
    let big_ticket = |id: u64, code: &'static str| MockTicket {
        id,
        state: "pending",
        short_code: code,
        resource: String::from("/work/large.sh"),
        preview: String::from("write /work/large.sh"),
        full_content: Some(payload_12k.clone()),
        content_truncated: false,
        reason: None,
        precondition: None,
        mission_id: Some(1),
    };

    // 1. Clicking row `Allow` on an UNSELECTED truncated ticket (#2) MUST fetch `approval.show(2)`
    //    first and REFUSE to approve with 0 Trusted Prompt / approve calls!
    let mut row_block_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVE_BASE + 1, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    row_block_bus.approval_tickets = vec![short_ticket(1, "111111"), big_ticket(2, "222222")];
    let rep_blk = execute(&cfg, &mut row_block_bus).unwrap();
    assert_eq!(rep_blk.decisions, 0);
    assert!(row_block_bus.approval_show_calls.contains(&(2, 0, 8_192)));
    assert!(row_block_bus.trusted_prompts_shown.is_empty());
    assert!(
        !row_block_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "approval" && a == "approve")
    );
    assert_eq!(
        row_block_bus.node_text("status"),
        "Load full approval content before approving (payload truncated)"
    );

    // 2. Clicking row `Allow` on an UNSELECTED short ticket (#2, M14 style) fetches
    //    `approval.show(2)` first, confirms `truncated=false`, and approves in 1 click!
    let mut row_ok_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVE_BASE + 1, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    row_ok_bus.approval_tickets = vec![big_ticket(1, "111111"), short_ticket(2, "222222")];
    let rep_ok = execute(&cfg, &mut row_ok_bus).unwrap();
    assert_eq!(rep_ok.decisions, 1);
    assert!(row_ok_bus.approval_show_calls.contains(&(2, 0, 8_192)));
    assert_eq!(row_ok_bus.trusted_prompts_shown.len(), 1);
    assert!(
        row_ok_bus
            .calls
            .iter()
            .any(|(s, a, arg)| { s == "approval" && a == "approve" && arg == "2:once:0:222222" })
    );

    // 3. Idle `refresh()` MUST preserve already-loaded paginated chunks for the same ticket,
    //    and a hostile >256 KiB payload is safely capped with approval permanently blocked.
    let mut st_bus = MockAgentsBus::new([]);
    st_bus.approval_tickets = vec![big_ticket(10, "101010")];
    let mut st = state::GuardState::new(960, 640);
    st.refresh(&mut st_bus);
    assert!(st.selected_approval().unwrap().truncated);
    assert!(st.load_more_approval_content(10, &mut st_bus));
    {
        let det = st.selected_approval().unwrap();
        assert!(!det.truncated);
        assert_eq!(det.loaded_bytes, 12_000);
        assert_eq!(det.next_offset, 12_000);
    }
    st.refresh(&mut st_bus);
    {
        let det = st.selected_approval().unwrap();
        assert!(
            !det.truncated && det.loaded_bytes == 12_000,
            "idle refresh must not discard already-loaded approval chunks"
        );
    }

    // Hostile 270 KiB payload (> 256 KiB cap): never allocates past 256 KiB, keeps approval blocked.
    let huge_payload = build_sized_approval_payload(270_000, "HUGE_HEAD", "HUGE_TAIL");
    let mut huge_bus = MockAgentsBus::new([]);
    huge_bus.approval_tickets = vec![MockTicket {
        id: 11,
        state: "pending",
        short_code: "999999",
        resource: String::from("/work/hostile_huge.bin"),
        preview: String::from("write /work/hostile_huge.bin (270000 bytes)"),
        full_content: Some(huge_payload),
        content_truncated: false,
        reason: None,
        precondition: None,
        mission_id: Some(1),
    }];
    let mut huge_st = state::GuardState::new(960, 640);
    huge_st.refresh(&mut huge_bus);
    for _ in 0..40 {
        let _ = huge_st.load_more_approval_content(11, &mut huge_bus);
    }
    let huge_det = huge_st.selected_approval().unwrap();
    assert!(huge_det.full_content.len() <= 256 * 1024);
    assert!(huge_det.truncated);
    assert!(huge_st.status_line.contains("256 KiB"));
    huge_st.approve_once(11, &mut huge_bus);
    huge_st.approve_for_mission(11, &mut huge_bus);
    assert!(huge_bus.trusted_prompts_shown.is_empty());
    assert!(
        !huge_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "approval" && a == "approve")
    );

    // Failed `approval.show` MUST fail closed (never approve from `approval.list` summary).
    let mut fail_bus = MockAgentsBus::new([]);
    fail_bus.approval_tickets = vec![short_ticket(12, "121212")];
    fail_bus.approval_show_fail = true;
    let mut fail_st = state::GuardState::new(960, 640);
    fail_st.refresh(&mut fail_bus);
    fail_st.approve_once(12, &mut fail_bus);
    assert!(fail_bus.trusted_prompts_shown.is_empty());
    assert!(fail_st.status_line.contains("approval blocked"));
}

#[test]
fn live_vfs_write_hides_and_refuses_for_mission_button() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    bus.ticket_service_override = Some(("vfs", "write"));
    bus.approval_tickets = vec![MockTicket {
        id: 21,
        state: "pending",
        short_code: "ab12cd",
        resource: String::from("/work/tienda/app.js"),
        preview: String::from("write /work/tienda/app.js content=\"REVIEWED\""),
        full_content: Some(String::from("REVIEWED\n")),
        content_truncated: false,
        reason: Some(String::from("Update storefront script")),
        precondition: Some(String::from("/work/tienda/app.js gen=3")),
        mission_id: Some(1),
    }];
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    // `For Mission` button MUST NOT be rendered for a live workspace `vfs.write` ticket!
    let has_once = bus
        .last_scene_nodes
        .iter()
        .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_APPROVAL_APPROVE_ONCE));
    let has_for_mission = bus
        .last_scene_nodes
        .iter()
        .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_APPROVAL_APPROVE_MISSION));
    assert!(has_once, "Approve Once button must still be rendered");
    assert!(
        !has_for_mission,
        "For Mission button MUST be hidden for live workspace vfs.write tickets"
    );

    // Direct invocation of `approve_for_mission` MUST also refuse without opening a Trusted Prompt.
    let mut st = state::GuardState::new(960, 640);
    st.refresh(&mut bus);
    st.approve_for_mission(21, &mut bus);
    assert!(
        bus.trusted_prompts_shown.is_empty(),
        "must not open Trusted Prompt for disallowed For Mission on live write"
    );
    assert!(
        st.status_line.contains("Approve Once"),
        "expected refusal status message: {}",
        st.status_line
    );
}

#[test]
fn agents_v6_theme_packs_calm_sidebar_tonal_diff_and_clip() {
    use rustic_sdk::ui_kit::{AccentKind, ThemePack};

    let cfg = GuardConfig::parse("").unwrap();
    for pack in ThemePack::ALL {
        let expected_pal = ThemePalette::for_pack(pack, AccentKind::Azure);
        let mut bus = MockAgentsBus::new([
            MockEvent::hw(0, "resize", "960x640"),
            MockEvent::hw(NODE_TAB_CHANGES, "click", ""),
            MockEvent::hw(0, "close", ""),
        ]);
        bus.shell_config = Some(Value::Map(vec![
            (
                String::from("theme_pack"),
                Value::Str(String::from(pack.as_str())),
            ),
            (String::from("accent"), Value::Str(String::from("azure"))),
        ]));
        execute(&cfg, &mut bus).unwrap();

        assert_eq!(
            bus.last_scene_cmds[0].get("color").and_then(Value::as_u64),
            Some(u64::from(expected_pal.bg_window)),
            "Agents bg_window must match ThemePack::{pack:?}"
        );
        assert!(
            bus.last_scene_cmds
                .iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6")),
            "Agents must emit text_v6 commands"
        );
        assert!(
            bus.last_scene_cmds
                .iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
                && bus
                    .last_scene_cmds
                    .iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip")),
            "Agents diff panel must wrap rows in push_clip/pop_clip"
        );
        assert!(
            !bus.last_scene_cmds.iter().any(|c| {
                c.get("kind").and_then(Value::as_str) == Some("rounded_border")
                    && c.get("color").and_then(Value::as_u64)
                        == Some(u64::from(expected_pal.accent))
                    && c.get("h").and_then(Value::as_u64).is_some_and(|h| h >= 36)
            }),
            "Selected sidebar session/mission cards must not draw neon accent outlines"
        );
        assert_scene_valid(
            &bus.last_scene_nodes,
            &bus.last_scene_cmds,
            bus.last_scene_wire_bytes,
            960,
            640,
        );
    }
}
