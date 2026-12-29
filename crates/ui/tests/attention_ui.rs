// SPDX-License-Identifier: Apache-2.0
//! Integration tests for Wave 3 / `M127` Decision Inbox UI, Focus Mode Panel,
//! Lock-Screen Privacy Redaction, and Quick Drawer hooks (`#295`, `#259`, `#318`).
//!
//! Compiles and passes identically under both default features and Clean Edition
//! (`--no-default-features --test attention_ui`).

use rustic_ui::{
    ATTENTION_UI_SCHEMA, ActionClass, AttentionUiError, DecisionInboxUi, Desktop, FocusPanelUi,
    FocusProfileMode, InputOrigin, KeyKind, LockScreenSafetyNoticeKind, MAX_FOCUS_QUEUE,
    QuickDrawerTab, Rect, Role, ShellOverlayKind, TrustedPromptKind, TrustedPromptRequest,
    UiAnnouncementKind, UiBypassReason, UiCardState, UiDecisionCard, UiDecisionGroup,
    UiDecisionOption, UiDecisionRoute, UiDeliveryDisposition, UiInboxAction, UiNotice,
    UiNoticeKind, UiRiskLevel, redact_for_lock_screen,
};

fn sample_three_way_card(
    id: &str,
    title: &str,
    requester: &str,
    digest: &str,
    deadline_tick: u64,
    route: UiDecisionRoute,
) -> UiDecisionCard {
    let human_only = route == UiDecisionRoute::HumanProtected;
    UiDecisionCard {
        request_id: String::from(id),
        group_id: None,
        title: String::from(title),
        summary: format!("Review package dependency strategy for {title}"),
        draft_snippet: None,
        requester: String::from(requester),
        route,
        risk_level: if human_only {
            UiRiskLevel::Elevated
        } else {
            UiRiskLevel::Moderate
        },
        options: vec![
            UiDecisionOption::new(
                "opt-pin-current",
                "Keep pinned v1.4",
                "Zero churn; delays upstream bugfix.",
                false,
                human_only,
            ),
            UiDecisionOption::new(
                "opt-upgrade-minor",
                "Upgrade to v1.5.2 (CoW branch)",
                "Applies security patch inside CoW branch; reversible before merge.",
                true,
                human_only,
            ),
            UiDecisionOption::new(
                "opt-defer-vendor",
                "Vendor local patch",
                "Increases local maintenance scope by 2 files.",
                false,
                human_only,
            ),
        ],
        expected_content_digest: String::from(digest),
        live_content_digest: String::from(digest),
        stale_reason: None,
        deadline_tick,
        blocked_work_count: 2,
        evidence_refs: vec![String::from("diff://mission-42/Cargo.lock")],
        affected_resources: vec![String::from("/work/app/Cargo.lock")],
        state: UiCardState::Pending,
    }
}

#[test]
fn keyboard_navigation_three_way_card_a11y_announcements_and_hardware_gate() {
    let mut inbox = DecisionInboxUi::new();
    assert_eq!(inbox.schema_version(), ATTENTION_UI_SCHEMA);
    assert_eq!(ATTENTION_UI_SCHEMA, "rustic-attention-ui-v1");
    assert!(inbox.bulk_grant_merge_forbidden());
    assert!(!inbox.suppresses_trusted_prompt());

    let mut first = sample_three_way_card(
        "dec-001",
        "Choose TLS crate update",
        "mission:42/builder",
        "sha256:aaaa1111",
        5_000,
        UiDecisionRoute::HumanProtected,
    );
    first.draft_snippet = Some(String::from("Bump rustic-tls from 1.4.0 to 1.5.2"));
    inbox.push_card(first).expect("push card 1");
    inbox
        .push_card(sample_three_way_card(
            "dec-002",
            "Format workspace docs",
            "mission:43/docs",
            "sha256:bbbb2222",
            6_000,
            UiDecisionRoute::PolicyRoutine,
        ))
        .expect("push card 2");

    // Verify recommendation badge is strictly separated from approval control.
    let card1 = inbox.current_card().expect("card 1 selected");
    assert_eq!(card1.recommended_option_index(), Some(1));
    assert!(!card1.options[1].recommendation_grants_authority());
    assert_eq!(card1.options[1].action_class, ActionClass::HumanOnly);
    let rec_badge = card1.recommendation_badge().expect("recommendation badge");
    assert!(rec_badge.contains("Advisory recommendation (does not approve)"));
    assert!(rec_badge.contains("Option 2"));

    // Keyboard Down -> selects dec-002, Up -> returns to dec-001.
    let down = inbox
        .handle_key(KeyKind::Down, InputOrigin::Hardware, 1_000)
        .expect("Down selects next card");
    assert_eq!(
        down,
        UiInboxAction::SelectedRequest {
            request_id: String::from("dec-002"),
            index: 1,
        }
    );
    let up = inbox
        .handle_key(KeyKind::Up, InputOrigin::Hardware, 1_010)
        .expect("Up returns to first card");
    assert_eq!(
        up,
        UiInboxAction::SelectedRequest {
            request_id: String::from("dec-001"),
            index: 0,
        }
    );

    // Keys 1..=3 focus typed options; key 4 fails closed with OptionOutOfRange.
    let focus_opt2 = inbox
        .handle_key(KeyKind::Char('2'), InputOrigin::Hardware, 1_020)
        .expect("focus option 2");
    assert_eq!(
        focus_opt2,
        UiInboxAction::FocusedOption {
            request_id: String::from("dec-001"),
            option_index: 1,
            choice_id: String::from("opt-upgrade-minor"),
        }
    );
    assert_eq!(
        inbox.handle_key(KeyKind::Char('4'), InputOrigin::Hardware, 1_025),
        Err(AttentionUiError::OptionOutOfRange)
    );

    // Screen-reader announcement covers position, title, requester, blocked count, expiry,
    // separate advisory recommendation, and focused option consequences.
    let ann = inbox.a11y_announce_current(1_020);
    assert!(ann.contains("Decision 1 of 2: Choose TLS crate update"));
    assert!(ann.contains("Requester: mission:42/builder"));
    assert!(ann.contains("2 blocked tasks"));
    assert!(ann.contains("expires in 3980 ticks"));
    assert!(ann.contains("Advisory recommendation (does not approve)"));
    assert!(ann.contains("Focused option 2 of 3: Upgrade to v1.5.2 (CoW branch)"));
    assert!(ann.contains("Hardware confirm required"));

    // Synthetic Enter on a HumanProtected option MUST fail closed (ADR-0007).
    let synth = inbox.handle_key(KeyKind::Enter, InputOrigin::Synthetic, 1_030);
    assert_eq!(synth, Err(AttentionUiError::HardwareOriginRequired));
    assert!(inbox.current_card().unwrap().state.is_open());

    // Project into Desktop SemanticTree and verify passive recommendation label & zero Approve All.
    let tree = inbox.to_semantic_tree(Rect::new(0, 0, 520, 420), 1_030);
    assert!(
        tree.nodes
            .iter()
            .any(|n| n.name == "recommendation_badge" && n.role == Role::Label)
    );
    assert!(tree.nodes.iter().any(|n| n.name == "apply_decision"
        && n.role == Role::Button
        && n.value == "hardware_confirm_required"));
    assert!(
        !tree
            .nodes
            .iter()
            .any(|n| n.text.to_ascii_lowercase().contains("approve all"))
    );
    let mut desktop = Desktop::new(800, 600);
    let wid = desktop
        .open_window(
            1,
            String::from("Decision Inbox"),
            Rect::new(40, 60, 520, 420),
        )
        .expect("open inbox window");
    desktop.set_window_tree(wid, tree).expect("attach tree");
    let sr_first = desktop
        .focus_cycle(wid, false)
        .expect("focus cycle")
        .expect("sr entry");
    assert!(!sr_first.announcement.is_empty());

    // Physical Hardware Enter commits ONLY the focused option on dec-001.
    let committed = inbox
        .handle_key(KeyKind::Enter, InputOrigin::Hardware, 1_040)
        .expect("hardware enter commits");
    assert_eq!(
        committed,
        UiInboxAction::OptionCommitted {
            request_id: String::from("dec-001"),
            choice_id: String::from("opt-upgrade-minor"),
            option_index: 1,
            required_hardware_origin: true,
            individual_review: true,
        }
    );
    // Double submit on resolved card fails closed (single-winner race safety).
    assert_eq!(
        inbox.handle_key(KeyKind::Enter, InputOrigin::Hardware, 1_045),
        Err(AttentionUiError::AlreadyResolved)
    );

    // Move to dec-002 -> Defer with 'D', then dismiss with Esc -> no authority granted.
    let _ = inbox
        .handle_key(KeyKind::Down, InputOrigin::Hardware, 1_050)
        .unwrap();
    assert_eq!(
        inbox.handle_key(KeyKind::Char('d'), InputOrigin::Hardware, 1_060),
        Ok(UiInboxAction::Deferred {
            request_id: String::from("dec-002"),
        })
    );
    assert!(matches!(
        inbox.current_card().unwrap().state,
        UiCardState::Deferred {
            deferred_at_tick: 1_060
        }
    ));
    assert_eq!(
        inbox.handle_key(KeyKind::Escape, InputOrigin::Hardware, 1_070),
        Ok(UiInboxAction::Dismissed {
            request_id: Some(String::from("dec-002")),
        })
    );

    // Timeout expiry NEVER grants access.
    assert_eq!(inbox.expire_due_cards(6_500), 1);
    assert_eq!(inbox.current_card().unwrap().state, UiCardState::Expired);
    let _ = inbox
        .handle_key(KeyKind::Char('1'), InputOrigin::Hardware, 6_510)
        .unwrap();
    assert_eq!(
        inbox.handle_key(KeyKind::Enter, InputOrigin::Hardware, 6_515),
        Err(AttentionUiError::CardExpired)
    );

    // 'F' cycles all 5 Focus modes deterministically with screen-reader notices.
    let expected_cycle = [
        FocusProfileMode::Focus,
        FocusProfileMode::Meeting,
        FocusProfileMode::Rest,
        FocusProfileMode::Overnight,
        FocusProfileMode::Available,
    ];
    for expected in expected_cycle {
        let act = inbox
            .handle_key(KeyKind::Char('f'), InputOrigin::Hardware, 6_520)
            .expect("cycle focus mode");
        assert!(matches!(
            act,
            UiInboxAction::FocusModeChanged { current, .. } if current == expected
        ));
        assert_eq!(inbox.focus_mode(), expected);
    }
    assert!(
        inbox
            .announcement_log()
            .iter()
            .any(|a| a.kind == UiAnnouncementKind::FocusModeChanged)
    );
}

#[test]
fn grouped_decisions_forbid_bulk_approve_and_require_individual_review() {
    let mut inbox = DecisionInboxUi::new();
    for (id, title) in [
        ("grp-req-1", "Allow read on /work/src"),
        ("grp-req-2", "Allow CoW write on /work/docs"),
        ("grp-req-3", "Allow local test run"),
    ] {
        let mut card = sample_three_way_card(
            id,
            title,
            "agent:99/planner",
            "sha256:fresh-batch",
            9_000,
            UiDecisionRoute::HumanProtected,
        );
        card.group_id = Some(String::from("mission-99-batch"));
        inbox.push_card(card).expect("push grouped card");
    }

    let mut group = UiDecisionGroup::new(
        "mission-99-batch",
        "Mission 99 Plan Decisions",
        "Related decisions grouped for visual clarity only.",
        vec![
            String::from("grp-req-1"),
            String::from("grp-req-2"),
            String::from("grp-req-3"),
        ],
    );
    assert!(group.bulk_grant_merge_forbidden);
    assert!(!group.bulk_approve_allowed());
    // Even if a caller mutates the field to false before registration, register_group enforces true.
    group.bulk_grant_merge_forbidden = false;
    inbox.register_group(group).expect("register group");
    assert!(inbox.groups()[0].bulk_grant_merge_forbidden);

    // Attempting bulk approve MUST fail closed even with Hardware input (ADR-0002).
    assert_eq!(
        inbox.attempt_bulk_approve_group("mission-99-batch", InputOrigin::Hardware),
        Err(AttentionUiError::BulkGrantMergeForbidden)
    );
    let status_before = inbox
        .group_review_status("mission-99-batch")
        .expect("group status");
    assert_eq!(status_before.total_items, 3);
    assert_eq!(status_before.resolved_items, 0);
    assert_eq!(status_before.pending_items, 3);
    assert!(status_before.individual_review_required);
    assert!(status_before.bulk_grant_merge_forbidden);

    // Screen-reader announcement explicitly warns that grouped items need individual review.
    let ann = inbox.a11y_announce_current(100);
    assert!(ann.contains("Group 'Mission 99 Plan Decisions': individual review required"));
    assert!(ann.contains("bulk approve disabled"));

    // Approving item 1 resolves ONLY item 1; sibling items 2 and 3 remain strictly pending.
    let _ = inbox
        .handle_key(KeyKind::Char('1'), InputOrigin::Hardware, 120)
        .unwrap();
    let res = inbox
        .handle_key(KeyKind::Enter, InputOrigin::Hardware, 130)
        .expect("individual approve item 1");
    assert!(matches!(
        res,
        UiInboxAction::OptionCommitted {
            ref request_id,
            individual_review: true,
            ..
        } if request_id == "grp-req-1"
    ));

    let status_after_one = inbox
        .group_review_status("mission-99-batch")
        .expect("group status after 1");
    assert_eq!(status_after_one.resolved_items, 1);
    assert_eq!(status_after_one.pending_items, 2);
    assert!(inbox.cards()[1].state.is_open());
    assert!(inbox.cards()[2].state.is_open());
}

#[test]
fn stale_draft_digest_drift_shows_banner_and_disables_apply() {
    let mut inbox = DecisionInboxUi::new();
    let mut draft_card = sample_three_way_card(
        "dec-draft-7",
        "Approve quarterly report email draft",
        "agent:7/writer",
        "sha256:draft-v1-aaaa",
        8_000,
        UiDecisionRoute::HumanProtected,
    );
    draft_card.draft_snippet = Some(String::from("Draft v1: Q4 numbers finalized."));
    inbox.push_card(draft_card).expect("push draft card");

    assert!(!inbox.current_card().unwrap().is_stale());
    assert!(inbox.current_card().unwrap().can_apply_option(0, 500));
    assert_eq!(inbox.current_card().unwrap().stale_evidence_banner(), None);

    // Content digest drifts after planning -> card marked stale & screen-reader alerted.
    let drifted = inbox
        .update_live_content_digest(
            "dec-draft-7",
            "sha256:draft-v2-bbbb",
            Some(String::from("human edited draft body after proposal")),
        )
        .expect("update live digest");
    assert!(drifted);

    let card = inbox.current_card().unwrap();
    assert!(card.is_stale());
    assert!(!card.can_apply_option(0, 510));
    let banner = card.stale_evidence_banner().expect("stale banner");
    assert!(banner.contains("STALE EVIDENCE WARNING"));
    assert!(banner.contains("human edited draft body after proposal"));
    assert!(
        card.approval_button_label(0, 510)
            .contains("Apply disabled (Stale draft")
    );
    assert!(
        inbox
            .a11y_announce_current(510)
            .contains("STALE EVIDENCE WARNING")
    );
    assert!(
        inbox
            .a11y_urgent_banner()
            .expect("stale urgent banner")
            .contains("STALE EVIDENCE WARNING")
    );

    // SemanticTree degrades apply control to disabled passive Role::Label.
    let tree = inbox.to_semantic_tree(Rect::new(0, 0, 500, 380), 510);
    let apply_node = tree
        .nodes
        .iter()
        .find(|n| n.name == "apply_decision")
        .expect("apply node");
    assert_eq!(apply_node.role, Role::Label);
    assert_eq!(apply_node.value, "disabled");
    assert!(apply_node.actions.is_empty());

    // Pressing Enter with physical Hardware input MUST still fail closed while stale!
    assert_eq!(
        inbox.handle_key(KeyKind::Enter, InputOrigin::Hardware, 520),
        Err(AttentionUiError::StaleEvidenceDraftChanged)
    );
    assert!(inbox.current_card().unwrap().state.is_open());

    // Re-syncing live digest after explicit refresh/re-review re-enables apply.
    let still_stale = inbox
        .update_live_content_digest("dec-draft-7", "sha256:draft-v1-aaaa", None)
        .expect("re-sync digest");
    assert!(!still_stale);
    assert!(inbox.current_card().unwrap().can_apply_option(0, 530));
    assert!(
        inbox
            .handle_key(KeyKind::Enter, InputOrigin::Hardware, 540)
            .is_ok()
    );
}

#[test]
fn focus_modes_batch_routine_while_never_suppressing_critical_trusted_or_a11y() {
    let mut focus = FocusPanelUi::new();
    let mut desktop = Desktop::new(1280, 800);
    assert!(!focus.model_notification_exposure_allowed());

    // Verify unconditional ADR-0007 & safety bypass across ALL 5 FocusProfileModes + DND.
    for mode in [
        FocusProfileMode::Available,
        FocusProfileMode::Focus,
        FocusProfileMode::Meeting,
        FocusProfileMode::Rest,
        FocusProfileMode::Overnight,
    ] {
        focus.set_mode(mode);
        desktop.set_focus_profile_mode(mode);
        assert!(
            !focus.suppresses_trusted_prompt(),
            "mode {} must never suppress Trusted Prompts",
            mode.label()
        );
        assert!(mode.should_bypass_focus(true));
        assert!(desktop.should_bypass_focus(true));
        assert!(focus.should_bypass_focus(UiNoticeKind::CriticalSystemWarning, false));
        assert!(focus.should_bypass_focus(UiNoticeKind::TrustedSystemPrompt, false));
        assert!(focus.should_bypass_focus(UiNoticeKind::AccessibilitySignal, false));
        assert_eq!(
            mode.should_bypass_focus(false),
            mode == FocusProfileMode::Available
        );
        assert_eq!(
            desktop.should_bypass_focus(false),
            mode == FocusProfileMode::Available
        );
    }

    // Start a timed 25-minute Focus session (1_500_000 ms ticks).
    focus.start_timed_session(FocusProfileMode::Focus, 10_000, 1_500_000);
    desktop.set_focus_profile_mode(FocusProfileMode::Focus);
    assert!(desktop.do_not_disturb());

    // Routine notices are batched; duplicates deduplicated; overflow tracked cleanly.
    let r1 = focus.ingest_notice(UiNotice::routine(
        "note-1",
        UiNoticeKind::RoutineDecision,
        "Update README badges",
        "Private preview body 1",
        "agent:2/docs",
        10_100,
    ));
    assert_eq!(
        r1,
        UiDeliveryDisposition::BatchedForHandoff { queued_len: 1 }
    );
    assert_eq!(
        focus.ingest_notice(UiNotice::routine(
            "note-1",
            UiNoticeKind::RoutineDecision,
            "Update README badges",
            "Duplicate",
            "agent:2/docs",
            10_105,
        )),
        UiDeliveryDisposition::Deduplicated
    );

    // Overflow beyond MAX_FOCUS_QUEUE records summarized_overflow_count without panicking.
    for i in 2..=(MAX_FOCUS_QUEUE + 3) {
        let _ = focus.ingest_notice(UiNotice::routine(
            format!("note-{i}"),
            UiNoticeKind::RoutineNotification,
            format!("Routine item {i}"),
            format!("Private body {i}"),
            "calendar",
            10_100 + i as u64,
        ));
    }
    assert_eq!(focus.batched_routine().len(), MAX_FOCUS_QUEUE);
    assert_eq!(focus.summarized_overflow_count(), 3);

    // Critical warning, ADR-0007 Trusted System Prompt, Accessibility Signal, and allowlisted
    // urgent contact ALL bypass Focus immediately.
    assert_eq!(
        focus.ingest_notice(UiNotice::urgent_system(
            "crit-thermal",
            UiNoticeKind::CriticalSystemWarning,
            "CPU temperature critical (96 C)",
            20_000,
        )),
        UiDeliveryDisposition::DeliveredImmediately {
            reason: UiBypassReason::CriticalSystemWarning,
        }
    );
    assert_eq!(
        focus.ingest_notice(UiNotice::urgent_system(
            "trusted-42",
            UiNoticeKind::TrustedSystemPrompt,
            "Hardware approval required for mission #42 merge",
            20_100,
        )),
        UiDeliveryDisposition::DeliveredImmediately {
            reason: UiBypassReason::TrustedSystemPrompt,
        }
    );
    assert_eq!(
        focus.ingest_notice(UiNotice::urgent_system(
            "a11y-1",
            UiNoticeKind::AccessibilitySignal,
            "Braille display disconnected",
            20_200,
        )),
        UiDeliveryDisposition::DeliveredImmediately {
            reason: UiBypassReason::AccessibilitySignal,
        }
    );
    assert!(
        focus
            .a11y_urgent_banner()
            .expect("urgent banner active")
            .contains("URGENT")
    );

    // Compositor Desktop still displays ADR-0007 Trusted System Prompt while Focus/DND is active.
    let prompt_id = desktop.show_trusted_prompt(TrustedPromptRequest {
        prompt_id: 42,
        kind: TrustedPromptKind::Approval,
        title: String::from("Approve Mission Merge"),
        actor: String::from("agent:42"),
        action_summary: String::from("Merge branch /missions/42"),
        detail_lines: vec![String::from("2 files modified")],
        agent_reason: Some(String::from("Tests pass")),
        digest_short: String::from("deadbe"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms: 20_100,
    });
    assert_eq!(prompt_id, 42);
    assert!(desktop.has_trusted_prompt());
    let _ = desktop.render();

    // Independent work completes during focus without interrupting; expiry produces handoff summary.
    focus.record_completed_independent_task("Compiled rustic-ui unit suite");
    focus.record_completed_independent_task("Indexed local workspace docs");
    assert_eq!(focus.tick_expiry(500_000, &[]), None);

    let pending_cards = vec![sample_three_way_card(
        "dec-after-focus",
        "Merge branch 42",
        "agent:42",
        "sha256:cccc",
        9_000_000,
        UiDecisionRoute::HumanProtected,
    )];
    let handoff = focus
        .tick_expiry(1_600_000, &pending_cards)
        .expect("focus expired -> handoff summary");
    assert_eq!(handoff.ended_mode, FocusProfileMode::Focus);
    assert_eq!(focus.mode(), FocusProfileMode::Available);
    assert_eq!(handoff.completed_independent_tasks.len(), 2);
    assert_eq!(handoff.batched_routine_count, MAX_FOCUS_QUEUE);
    assert_eq!(handoff.summarized_overflow_count, 3);
    assert_eq!(handoff.urgent_bypass_count, 3);
    assert_eq!(handoff.pending_decision_count, 1);
    assert!(!handoff.auto_consent_granted);
    assert!(handoff.individual_revalidation_required);
    assert!(
        handoff
            .a11y_summary
            .contains("Focus ended (Focus -> Available)")
    );
}

#[test]
fn lock_screen_privacy_redaction_and_quick_drawer_lock_clear() {
    let secret_draft = "SECRET wire transfer draft_text=ACCT-994812-IBAN";
    let secret_body = "SECRET: One-time payroll OTP 441902 for CEO";
    let private_requester = "alice.cfo@finance.internal";

    let mut inbox = DecisionInboxUi::new();
    inbox.focus_panel_mut().set_mode(FocusProfileMode::Meeting);

    for i in 1..=3 {
        let mut card = sample_three_way_card(
            &format!("priv-dec-{i}"),
            &format!("SECRET Payroll Transfer #{i}"),
            private_requester,
            "sha256:priv",
            99_000,
            UiDecisionRoute::HumanProtected,
        );
        card.draft_snippet = Some(String::from(secret_draft));
        inbox.push_card(card).expect("push private card");
    }

    // Queue private routine notification + safe critical warning + ADR-0007 notice + poisoned warning.
    let _ = inbox.focus_panel_mut().ingest_notice(UiNotice::routine(
        "priv-note-1",
        UiNoticeKind::RoutineNotification,
        "SECRET DM from Board",
        secret_body,
        "ceo@finance.internal",
        100,
    ));
    let _ = inbox
        .focus_panel_mut()
        .ingest_notice(UiNotice::urgent_system(
            "sys-batt",
            UiNoticeKind::CriticalSystemWarning,
            "Battery critically low: 4% remaining",
            110,
        ));
    let _ = inbox
        .focus_panel_mut()
        .ingest_notice(UiNotice::urgent_system(
            "adr7-prompt",
            UiNoticeKind::TrustedSystemPrompt,
            "ADR-0007 hardware confirmation waiting",
            120,
        ));
    // Defense-in-depth: even if a critical notice title accidentally embeds a secret token, scrub it.
    let _ = inbox
        .focus_panel_mut()
        .ingest_notice(UiNotice::urgent_system(
            "sys-poisoned",
            UiNoticeKind::CriticalSystemWarning,
            "Alert SECRET sk-live-9999 leaked",
            130,
        ));

    // Populate compositor Desktop notifications + Quick Access Drawer, then lock together.
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_reduced_motion(true);
    desktop.push_notification(
        String::from("SECRET Payroll Alert"),
        String::from(secret_body),
    );
    desktop.set_shell_overlay(ShellOverlayKind::QuickAccessDrawer);
    desktop.set_drawer_tab(QuickDrawerTab::Notifications);
    assert_eq!(desktop.notifications().len(), 1);
    assert_eq!(desktop.notification_inbox().len(), 1);

    inbox.lock_with_desktop(&mut desktop);

    // Quick Drawer private previews wiped & drawer closed on lock.
    assert!(desktop.notifications().is_empty());
    assert!(desktop.notification_inbox().is_empty());
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(inbox.is_locked());

    // Lock-screen redactor exposes ONLY generic counts + non-sensitive safety alerts.
    let redacted = redact_for_lock_screen(&inbox, inbox.focus_panel());
    assert_eq!(redacted.schema_version, ATTENTION_UI_SCHEMA);
    assert_eq!(redacted.focus_mode, FocusProfileMode::Meeting);
    assert_eq!(redacted.pending_decision_count, 3);
    assert_eq!(redacted.batched_notice_count, 1);
    assert!(redacted.private_previews_hidden);
    assert!(!redacted.suppresses_trusted_prompt);
    assert!(
        redacted
            .summary_line
            .contains("Focus: Meeting | 3 pending decisions")
    );
    assert!(redacted.summary_line.contains("(unlock to review)"));

    // Non-sensitive critical warning and ADR-0007 notice remain visible on lock screen.
    assert_eq!(redacted.safety_notices.len(), 3);
    assert!(redacted.safety_notices.iter().any(|n| {
        n.kind == LockScreenSafetyNoticeKind::CriticalSystemWarning
            && n.text.contains("Battery critically low: 4%")
    }));
    assert!(redacted.safety_notices.iter().any(|n| {
        n.kind == LockScreenSafetyNoticeKind::TrustedSystemPromptNotice
            && n.text.contains("ADR-0007 hardware confirmation waiting")
    }));

    // Verify ZERO private text leaks across summary, a11y, safety notices, and locked SemanticTree.
    let locked_ann = inbox.a11y_announce_current(200);
    let locked_tree = inbox.to_semantic_tree(Rect::new(0, 0, 500, 320), 200);
    let mut all_locked_surfaces = vec![
        redacted.summary_line.clone(),
        redacted.a11y_announcement.clone(),
        locked_ann,
    ];
    for notice in &redacted.safety_notices {
        all_locked_surfaces.push(notice.text.clone());
    }
    for node in &locked_tree.nodes {
        all_locked_surfaces.push(node.text.clone());
        all_locked_surfaces.push(node.value.clone());
    }
    for surface in &all_locked_surfaces {
        assert!(!surface.contains("SECRET"), "leaked SECRET in: {surface}");
        assert!(
            !surface.contains(secret_draft),
            "leaked draft_text in: {surface}"
        );
        assert!(
            !surface.contains("ACCT-994812"),
            "leaked draft account in: {surface}"
        );
        assert!(
            !surface.contains(secret_body),
            "leaked private body in: {surface}"
        );
        assert!(
            !surface.contains(private_requester),
            "leaked requester in: {surface}"
        );
        assert!(
            !surface.contains("sk-live-9999"),
            "leaked secret token in: {surface}"
        );
        assert!(
            !surface.contains("441902"),
            "leaked OTP digits in: {surface}"
        );
    }

    // Cannot commit private decisions while locked.
    assert_eq!(
        inbox.handle_key(KeyKind::Enter, InputOrigin::Hardware, 210),
        Err(AttentionUiError::LockedScreenInteractionDenied)
    );

    // Unlock restores interactive keyboard review cleanly.
    inbox.unlock();
    assert!(!inbox.is_locked());
    assert!(inbox.a11y_announce_current(220).contains("Decision 1 of 3"));
}
