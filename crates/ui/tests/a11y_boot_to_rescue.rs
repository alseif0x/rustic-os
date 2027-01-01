// SPDX-License-Identifier: Apache-2.0
//! Wave 3 Finale / M129 Part 1 (`#284`) verification tests:
//! - Mouse-free keyboard + spoken-feedback journey across all 6 surfaces (`Installer`, `Login`,
//!   `Desktop` incl. Control Center & Quick Drawer `Tab` nav, `TrustedPrompt`, `Settings`, `Rescue`);
//! - Frame luminance transitions (`OsHandoff -> Login -> Desktop -> ThemeChange -> Wake ->
//!   CrashRecovery`) verifying `bright_flash_frames == 0` and bright fallback flash rejection;
//! - Low-vision (`200%` text, WCAG AAA, `300%` magnifier, color filters, reduced motion) +
//!   `ADR-0007` Trusted Prompts confirming zero secret leakage in `spoken_log`/`caption_log`/`sr_log`;
//! - Offline captions/voice/eye-tracking/switch adapters blocked from hardware Trusted Prompts;
//! - Clean Edition (`--no-default-features`) 0% AI offline compatibility.

use rustic_ui::compositor::{A11yConfig, DARK_BOOT_SAFE_BG, HC_DESKTOP_BG};
use rustic_ui::input::{
    KEY_ENTER, KEY_ESC, KEY_LEFT, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_Q, KEY_RIGHT, KEY_SPACE, KEY_TAB,
};
use rustic_ui::{
    A11Y_BOOT_SCHEMA, A11yBootError, A11ySurfaceKind, AccentPreset, ActionClass,
    AssistiveActionRequest, AssistiveAdapterKind, AssistiveDispatchOutcome, AssistiveInputAdapter,
    AuditIssueKind, CONTROL_CENTER_FOCUS_IDS, Color, ColorFilter, Desktop, DesktopOutcome,
    DisplayControlBoundary, FrameLuminanceGuard, FrameTransitionStage, InputEvent, InputOrigin,
    LIGHT_SENSITIVE_PROFILE_SCHEMA, LightSensitiveProfile, LocalScreenReader, MASKED_INPUT_LABEL,
    MEDICAL_GUARANTEE_CLAIMED, PowerProfile, QuickDrawerTab, REDACTED_SECRET_LABEL, Rect, Role,
    SemanticNode, SemanticTree, ShellConfig, ShellOverlayKind, SpokenPriority, Surface, ThemeMode,
    TrustedPromptDecision, TrustedPromptKind, TrustedPromptRequest, apply_color_filter,
    audit_boot_to_rescue_surfaces, audit_surface_accessibility, build_trusted_prompt_semantic_tree,
    relative_luminance_x1000, wcag_contrast_ratio_x100,
};

fn press_key(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
    let out = desktop.handle_input(InputEvent::Key {
        code,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code,
        pressed: false,
    });
    out
}

fn press_combo(desktop: &mut Desktop, modifier: u16, code: u16) -> Vec<DesktopOutcome> {
    let _ = desktop.handle_input(InputEvent::Key {
        code: modifier,
        pressed: true,
    });
    let out = press_key(desktop, code);
    let _ = desktop.handle_input(InputEvent::Key {
        code: modifier,
        pressed: false,
    });
    out
}

fn add_button(tree: &mut SemanticTree, id: u32, name: &str, y: i32, actions: &[&str]) -> u32 {
    let mut n = SemanticNode::new(id, Role::Button, name, Rect::new(16, y, 180, 32));
    n.text = String::from(name);
    n.actions = actions.iter().map(|s| String::from(*s)).collect();
    tree.add_node(0, n)
}

fn add_input(t: &mut SemanticTree, id: u32, name: &str, val: &str, y: i32, acts: &[&str]) -> u32 {
    let mut n = SemanticNode::new(id, Role::TextInput, name, Rect::new(16, y, 240, 28));
    n.value = String::from(val);
    n.actions = acts.iter().map(|s| String::from(*s)).collect();
    t.add_node(0, n)
}

fn add_error(tree: &mut SemanticTree, id: u32, name: &str, text: &str, y: i32) -> u32 {
    let mut n = SemanticNode::new(id, Role::Label, name, Rect::new(16, y, 320, 24));
    n.text = String::from(text);
    n.actions = vec![String::from("alert")];
    tree.add_node(0, n)
}

fn build_installer_tree() -> SemanticTree {
    let mut t = SemanticTree::for_window("RusticOS Installer", Rect::new(0, 0, 640, 420));
    add_button(&mut t, 1, "Language English", 20, &["focus", "click"]);
    add_button(&mut t, 2, "Target Disk NVMe0", 60, &["focus", "click"]);
    add_input(
        &mut t,
        3,
        "Disk Encryption Passphrase",
        "InstallPass!2026",
        100,
        &["focus", "set_value", "password"],
    );
    add_error(
        &mut t,
        4,
        "Installer Error",
        "Selected target requires confirmation before format",
        140,
    );
    add_button(&mut t, 5, "Begin Install", 180, &["focus", "click"]);
    t
}

fn build_login_tree() -> SemanticTree {
    let mut t = SemanticTree::for_window("RusticOS Login", Rect::new(0, 0, 520, 340));
    add_input(&mut t, 1, "Username", "alice", 24, &["focus", "set_value"]);
    add_input(
        &mut t,
        2,
        "Password",
        "LoginSecret!99",
        64,
        &["focus", "set_value", "password"],
    );
    add_error(
        &mut t,
        3,
        "Login Error",
        "Authentication failed; check keyboard layout",
        104,
    );
    add_button(&mut t, 4, "Sign In", 144, &["focus", "click"]);
    add_button(&mut t, 5, "Enter Rescue Mode", 184, &["focus", "click"]);
    t
}

fn build_settings_tree() -> SemanticTree {
    let mut t = SemanticTree::for_window("Accessibility Settings", Rect::new(0, 0, 580, 400));
    let labels = [
        "Light-Sensitive Dark Startup",
        "WCAG AAA High Contrast",
        "Text Scale 200%",
        "Color Filter Deuteranopia",
        "Save Accessibility Profile",
    ];
    for (i, lbl) in labels.into_iter().enumerate() {
        add_button(
            &mut t,
            i as u32 + 1,
            lbl,
            20 + i as i32 * 40,
            &["focus", "click"],
        );
    }
    t
}

fn build_rescue_tree() -> SemanticTree {
    let mut t = SemanticTree::for_window("RusticOS Rescue Shell", Rect::new(0, 0, 640, 420));
    let mut doc = SemanticNode::new(
        1,
        Role::Document,
        "Recovery Log",
        Rect::new(16, 20, 580, 120),
    );
    doc.text = String::from("Last Known Good snapshot verified.");
    doc.actions = ["focus", "key", "escape"]
        .into_iter()
        .map(String::from)
        .collect();
    t.add_node(0, doc);
    add_error(
        &mut t,
        2,
        "Recovery Alert",
        "Previous boot fell back to Last Known Good snapshot",
        150,
    );
    for (i, lbl) in ["Verify Filesystem", "Restore LKG Snapshot", "Reboot System"]
        .into_iter()
        .enumerate()
    {
        add_button(
            &mut t,
            i as u32 + 3,
            lbl,
            190 + i as i32 * 40,
            &["focus", "click"],
        );
    }
    t
}

fn sample_trusted_request(detail_lines: Vec<String>) -> TrustedPromptRequest {
    TrustedPromptRequest {
        prompt_id: 42,
        kind: TrustedPromptKind::Approval,
        title: String::from("Confirm Mission Merge"),
        actor: String::from("agent:7/codex"),
        action_summary: String::from("Merge mission branch into workspace"),
        detail_lines,
        agent_reason: Some(String::from("Apply reviewed accessibility patch")),
        digest_short: String::from("9f86d081"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms: 1_000,
    }
}

#[test]
fn mouse_free_boot_to_rescue_journey_control_center_and_quick_drawer_tab_nav() {
    assert_eq!(A11Y_BOOT_SCHEMA, "rustic-a11y-boot-v1");

    let mut sr = LocalScreenReader::new();
    sr.set_captions_enabled(true);
    assert!(sr.offline_only());
    assert!(!sr.requires_ai());

    // 1. Installer & Login surfaces audited and navigated by keyboard + spoken feedback.
    let mut installer = build_installer_tree();
    let mut login = build_login_tree();
    for (surf, tree) in [
        (A11ySurfaceKind::Installer, &mut installer),
        (A11ySurfaceKind::Login, &mut login),
    ] {
        let count = tree.focusable_ids().len();
        for _ in 0..count {
            assert!(tree.focus_next().is_some());
            let cue = sr.announce_tree_focus(surf, tree).expect("spoken cue");
            assert_eq!(cue.surface, surf);
        }
        let _ = sr.read_tree_in_order(surf, tree);
    }

    // 2. Desktop editing + live Control Center & Quick Drawer Tab/Shift+Tab/Enter/Space/Esc nav.
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_a11y_config(A11yConfig {
        screen_reader: true,
        focus_ring: true,
        ..A11yConfig::default()
    });
    desktop.set_reduced_motion(true);

    let editor_wid = desktop
        .open_window(1, String::from("Notes"), Rect::new(80, 90, 480, 320))
        .expect("open editor");
    let mut desktop_tree = SemanticTree::for_window("Notes", Rect::new(0, 0, 476, 286));
    let draft_id = add_input(
        &mut desktop_tree,
        1,
        "Document Draft",
        "Hello",
        16,
        &["focus", "set_value"],
    );
    let save_id = add_button(&mut desktop_tree, 2, "Save Note", 56, &["focus", "click"]);
    add_error(
        &mut desktop_tree,
        3,
        "Status Alert",
        "Unsaved draft pending",
        96,
    );
    desktop
        .set_window_tree(editor_wid, desktop_tree.clone())
        .expect("set tree");

    // Tab into text field, type via keyboard, Tab to Save button, press Space to activate.
    let _ = press_key(&mut desktop, KEY_TAB);
    assert_eq!(
        desktop.window(editor_wid).unwrap().tree.focused_node(),
        Some(draft_id)
    );
    let _ = press_key(&mut desktop, rustic_ui::input::KEY_A);
    assert_eq!(
        desktop
            .window(editor_wid)
            .unwrap()
            .tree
            .get(draft_id)
            .unwrap()
            .value,
        "Helloa"
    );
    let _ = press_key(&mut desktop, KEY_TAB);
    assert_eq!(
        desktop.window(editor_wid).unwrap().tree.focused_node(),
        Some(save_id)
    );
    let save_out = press_key(&mut desktop, KEY_SPACE);
    assert!(save_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == editor_wid && ev.node_id == save_id && ev.action == "click"
    )));

    // Control Center keyboard navigation: Tab across all 11 items, Shift+Tab wrap, Enter/Space, Left/Right, Esc.
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    assert_eq!(desktop.control_center_focused_item(), None);

    let mut visited_cc = Vec::new();
    for _ in 0..CONTROL_CENTER_FOCUS_IDS.len() {
        let _ = press_key(&mut desktop, KEY_TAB);
        visited_cc.push(desktop.control_center_focused_item().expect("cc focus"));
    }
    assert_eq!(visited_cc.as_slice(), &CONTROL_CENTER_FOCUS_IDS);

    // Tab wraps back to "network"; Shift+Tab wraps back to "power"; Tab returns to "network".
    let _ = press_key(&mut desktop, KEY_TAB);
    assert_eq!(desktop.control_center_focused_item(), Some("network"));
    let _ = press_combo(&mut desktop, KEY_LEFTSHIFT, KEY_TAB);
    assert_eq!(desktop.control_center_focused_item(), Some("power"));
    let _ = press_key(&mut desktop, KEY_TAB);
    assert_eq!(desktop.control_center_focused_item(), Some("network"));

    // Activate Network tile with Enter without touching the mouse (opens Settings Wi-Fi via Supervisor).
    let net_before = desktop.shell_telemetry().net_online;
    let cc_net_out = press_key(&mut desktop, KEY_ENTER);
    assert_eq!(desktop.shell_telemetry().net_online, net_before);
    assert!(cc_net_out.contains(&DesktopOutcome::LaunchRequested(String::from("toggle_net"))));
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    // Re-open Control Center for keyboard slider navigation check.
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    let _ = press_key(&mut desktop, KEY_TAB);
    assert_eq!(desktop.control_center_focused_item(), Some("network"));

    // Tab to vol_slider (index 5) and step volume with Left/Right + Space, rendering focus ring cleanly.
    for _ in 0..5 {
        let _ = press_key(&mut desktop, KEY_TAB);
    }
    assert_eq!(desktop.control_center_focused_item(), Some("vol_slider"));
    let vol_before = desktop.tray_volume_pct();
    let vol_out = press_key(&mut desktop, KEY_LEFT);
    assert_eq!(desktop.tray_volume_pct(), vol_before.saturating_sub(10));
    assert!(
        vol_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(s) if s.starts_with("vol_set:")))
    );
    let _ = press_key(&mut desktop, KEY_RIGHT);
    assert_eq!(desktop.tray_volume_pct(), vol_before);
    let _ = desktop.render();

    // Esc closes Control Center cleanly and emits a screen-reader closure announcement.
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(
        desktop
            .screen_reader_log()
            .last()
            .expect("sr close")
            .announcement
            .contains("Control Center")
    );

    // Quick Access Drawer keyboard navigation via Super+Q -> Tab -> Enter (switch to Focus tab) -> Space toggle -> Esc.
    let _ = press_combo(&mut desktop, KEY_LEFTMETA, KEY_Q);
    assert_eq!(
        (desktop.active_overlay(), desktop.drawer_tab()),
        (
            ShellOverlayKind::QuickAccessDrawer,
            QuickDrawerTab::Performance
        )
    );

    // Tab through Performance tab rail + controls (verify full wrap without focus trap).
    let perf_items = desktop.quick_drawer_focus_ids();
    let mut visited_qd = Vec::new();
    for _ in 0..perf_items.len() {
        let _ = press_key(&mut desktop, KEY_TAB);
        visited_qd.push(desktop.quick_drawer_focused_item().expect("qd focus"));
    }
    assert_eq!(visited_qd.as_slice(), perf_items);

    // Activate Power Profile Performance via Enter on "power_performance".
    while desktop.quick_drawer_focused_item() != Some("power_performance") {
        let _ = press_key(&mut desktop, KEY_TAB);
    }
    let perf_out = press_key(&mut desktop, KEY_ENTER);
    assert_eq!(
        desktop.shell_telemetry().power_profile,
        PowerProfile::Performance
    );
    assert!(
        perf_out.contains(&DesktopOutcome::LaunchRequested(String::from(
            "power_mode:performance"
        )))
    );

    // Tab to "tab_focus", press Enter to switch tab, then Tab straight into "dnd" and toggle with Space!
    while desktop.quick_drawer_focused_item() != Some("tab_focus") {
        let _ = press_key(&mut desktop, KEY_TAB);
    }
    let _ = press_key(&mut desktop, KEY_ENTER);
    assert_eq!(desktop.drawer_tab(), QuickDrawerTab::Focus);
    assert_eq!(desktop.quick_drawer_focused_item(), Some("tab_focus"));
    let _ = press_key(&mut desktop, KEY_TAB);
    assert_eq!(desktop.quick_drawer_focused_item(), Some("dnd"));
    assert!(!desktop.do_not_disturb());
    let _ = press_key(&mut desktop, KEY_SPACE);
    assert!(desktop.do_not_disturb());
    let _ = desktop.render();

    // Reverse Tab wraps cleanly back to tab_focus, and Esc closes Quick Drawer.
    let _ = press_combo(&mut desktop, KEY_LEFTSHIFT, KEY_TAB);
    assert_eq!(desktop.quick_drawer_focused_item(), Some("tab_focus"));
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(desktop.screen_reader_log().iter().any(|e| {
        e.announcement.contains("Quick Drawer") || e.announcement.contains("Do Not Disturb")
    }));

    // 3. TrustedPrompt, Settings, and Rescue surfaces audited together with Installer, Login, Desktop.
    let tp_req = sample_trusted_request(vec![String::from("Scope: /workspace/docs/a11y.md")]);
    let trusted_tree = build_trusted_prompt_semantic_tree(&tp_req);
    let settings_tree = build_settings_tree();
    let rescue_tree = build_rescue_tree();

    let tp_cue = sr.announce_trusted_prompt(&tp_req).expect("tp spoken");
    assert_eq!(tp_cue.priority, SpokenPriority::Assertive);
    assert!(
        tp_cue
            .announcement
            .contains("Hardware confirmation required")
    );

    let desktop_live_tree = desktop.window(editor_wid).unwrap().tree.clone();
    let summary = audit_boot_to_rescue_surfaces(&[
        (A11ySurfaceKind::Installer, &installer),
        (A11ySurfaceKind::Login, &login),
        (A11ySurfaceKind::Desktop, &desktop_live_tree),
        (A11ySurfaceKind::TrustedPrompt, &trusted_tree),
        (A11ySurfaceKind::Settings, &settings_tree),
        (A11ySurfaceKind::Rescue, &rescue_tree),
    ]);
    assert!(
        summary.all_passed,
        "expected all 6 surfaces to pass: {summary:?}"
    );
    assert!(summary.missing_surfaces.is_empty());
    assert_eq!(summary.total_focus_traps, 0);
    assert_eq!(summary.total_unlabeled_controls, 0);
    assert_eq!(summary.reports.len(), 6);
    assert!(!sr.caption_log().is_empty());

    // Negative auditor tests: trap, unlabeled control, zero-size focusable, empty error, missing escape.
    let mut bad = SemanticTree::for_window("Broken Surface", Rect::new(0, 0, 400, 300));
    let mut trapped_doc =
        SemanticNode::new(1, Role::Document, "Trap Doc", Rect::new(0, 0, 200, 100));
    trapped_doc.actions = vec![String::from("focus"), String::from("key")];
    bad.add_node(0, trapped_doc);
    let unlabeled = SemanticNode::new(2, Role::Button, "   ", Rect::new(10, 120, 80, 24));
    bad.add_node(0, unlabeled);
    let zero_btn = SemanticNode::new(3, Role::Button, "Hidden", Rect::new(0, 0, 0, 0));
    bad.add_node(0, zero_btn);
    let mut empty_err =
        SemanticNode::new(4, Role::Label, "Error Banner", Rect::new(10, 160, 200, 20));
    empty_err.actions = vec![String::from("error")];
    bad.add_node(0, empty_err);

    let bad_rep = audit_surface_accessibility(A11ySurfaceKind::TrustedPrompt, &bad);
    assert!(!bad_rep.passed() && bad_rep.focus_traps >= 2);
    assert_eq!(
        (
            bad_rep.unlabeled_controls,
            bad_rep.zero_sized_focusables,
            bad_rep.empty_error_announcements
        ),
        (1, 1, 1)
    );
    assert!(
        bad_rep
            .issues
            .iter()
            .any(|i| i.kind == AuditIssueKind::FocusTrap)
    );
    assert!(
        bad_rep
            .issues
            .iter()
            .any(|i| i.kind == AuditIssueKind::MissingEscapePath)
    );
}

#[test]
fn zero_bright_flash_transitions_and_bright_fallback_rejection() {
    const { assert!(!MEDICAL_GUARANTEE_CLAIMED) };
    let profile = LightSensitiveProfile::dark_safe_preset();
    assert!(!profile.medical_guarantee_claimed);
    assert_eq!(profile.validate(), Ok(()));

    // Persistence roundtrip and fail-closed validation on medical guarantee claim or invalid scales.
    let encoded = profile.encode_config();
    assert!(encoded.contains(LIGHT_SENSITIVE_PROFILE_SCHEMA));
    let decoded = LightSensitiveProfile::parse_config(&encoded).expect("parse persisted profile");
    assert_eq!(decoded, profile);

    let claimed_medical = encoded.replace(
        "medical_guarantee_claimed=false",
        "medical_guarantee_claimed=true",
    );
    assert_eq!(
        LightSensitiveProfile::parse_config(&claimed_medical),
        Err(A11yBootError::MedicalGuaranteeUnsupported)
    );
    let bad_mag = encoded.replace("magnifier_pct=100", "magnifier_pct=450");
    assert_eq!(
        LightSensitiveProfile::parse_config(&bad_mag),
        Err(A11yBootError::InvalidMagnifierPct(450))
    );

    // Honest DisplayControlBoundary separation (OS software vs hardware backlight / firmware / HDR).
    let bounds = profile.boundaries();
    assert_eq!(bounds.len(), 5);
    assert!(bounds.iter().any(
        |b| b.boundary == DisplayControlBoundary::PixelLuminanceAdjustment && b.os_controlled
    ));
    assert!(
        bounds
            .iter()
            .any(|b| b.boundary == DisplayControlBoundary::GuestFramebuffer && b.os_controlled)
    );
    for external in [
        DisplayControlBoundary::PhysicalBacklightHw,
        DisplayControlBoundary::FirmwarePreHandoff,
        DisplayControlBoundary::HdrPipeline,
    ] {
        assert!(
            bounds
                .iter()
                .any(|b| b.boundary == external && !b.os_controlled && !b.verified_in_host_tests)
        );
    }

    // Apply light-sensitive profile to real Desktop and capture all 6 transition stages.
    let mut desktop = Desktop::new(640, 400);
    profile
        .apply_to_desktop(&mut desktop, true)
        .expect("apply light-sensitive profile");
    assert!(desktop.a11y_config().light_sensitive_mode);
    assert_eq!(desktop.a11y_config().dark_boot_safe_bg(), DARK_BOOT_SAFE_BG);
    assert_eq!(
        desktop.a11y_config().desktop_bg(ThemeMode::Light),
        DARK_BOOT_SAFE_BG
    );

    let mut guard = FrameLuminanceGuard::from_profile(&profile);

    // 1. OsHandoff: dark framebuffer handoff surface.
    let s1 = guard.capture_solid_frame(
        FrameTransitionStage::OsHandoff,
        desktop.a11y_config().dark_boot_safe_bg(),
    );
    assert!(!s1.is_bright_flash);

    // 2. Login: dark login screen.
    let login_surf = Surface::new(640, 400, profile.safe_startup_bg());
    let s2 = guard.capture_surface(FrameTransitionStage::Login, &login_surf);
    assert!(!s2.is_bright_flash);

    // 3. Desktop: dark rendered compositor desktop with open window.
    let wid = desktop
        .open_window(1, String::from("Editor"), Rect::new(40, 56, 360, 220))
        .expect("open window");
    let _ = wid;
    let (desk_surf, _) = desktop.render();
    let s3 = guard.capture_surface(FrameTransitionStage::Desktop, desk_surf);
    assert!(
        !s3.is_bright_flash,
        "dark desktop should stay below luminance ceiling: {s3:?}"
    );

    // 4. ThemeChange: switching dark accent + high contrast dark stays below ceiling.
    let sc = ShellConfig {
        accent: AccentPreset::EmeraldMoss,
        ..ShellConfig::default()
    };
    desktop.set_shell_config(sc);
    let mut hc = desktop.a11y_config();
    hc.high_contrast = true;
    desktop.set_a11y_config(hc);
    assert_eq!(desktop.a11y_config().dark_boot_safe_bg(), HC_DESKTOP_BG);
    let (hc_surf, _) = desktop.render();
    let s4 = guard.capture_surface(FrameTransitionStage::ThemeChange, hc_surf);
    assert!(!s4.is_bright_flash, "dark HC theme change flashed: {s4:?}");

    // 5. Wake: resumed dark desktop frame.
    let (wake_surf, _) = desktop.render();
    let s5 = guard.capture_surface(FrameTransitionStage::Wake, wake_surf);
    assert!(!s5.is_bright_flash);

    // 6. CrashRecovery: dark rescue surface (never white fallback).
    let rescue_surf = Surface::new(640, 400, profile.safe_startup_bg());
    let s6 = guard.capture_surface(FrameTransitionStage::CrashRecovery, &rescue_surf);
    assert!(!s6.is_bright_flash);

    let report = guard.report();
    assert!(report.passed(), "expected zero bright flashes: {report:?}");
    assert_eq!(report.bright_flash_frames, 0);
    assert!(report.missing_stages.is_empty());
    assert!(!report.medical_guarantee_claimed);

    // Negative injection: a bright white fallback frame during CrashRecovery or Light theme flash MUST be flagged!
    let mut failing_guard = FrameLuminanceGuard::from_profile(&profile);
    let _ = failing_guard.capture_solid_frame(FrameTransitionStage::OsHandoff, DARK_BOOT_SAFE_BG);
    let white_flash =
        failing_guard.capture_solid_frame(FrameTransitionStage::CrashRecovery, Color::WHITE);
    assert!(white_flash.is_bright_flash);
    assert!(white_flash.mean_luminance_x1000 >= 990);

    let mut light_desktop = Desktop::new(640, 400);
    light_desktop.set_theme(ThemeMode::Light);
    let (light_surf, _) = light_desktop.render();
    let theme_flash = failing_guard.capture_surface(FrameTransitionStage::ThemeChange, light_surf);
    assert!(
        theme_flash.is_bright_flash,
        "bright light-theme flash must be detected: {theme_flash:?}"
    );
    assert_eq!(failing_guard.bright_flash_frames(), 2);
    assert!(!failing_guard.report().passed());

    // Document dimming + color filters + WCAG AAA contrast ratio verification.
    let dimmed_white = profile.transform_document_color(Color::WHITE);
    assert!(relative_luminance_x1000(dimmed_white) < 400);
    assert!(wcag_contrast_ratio_x100(Color::WHITE, HC_DESKTOP_BG) >= 2000);
    for filter in ColorFilter::ALL {
        let c = apply_color_filter(Color::rgb(0xE8, 0x70, 0x3A), filter);
        assert_eq!(c.a, 255);
        if filter == ColorFilter::Grayscale {
            assert_eq!((c.r, c.g), (c.g, c.b));
        }
    }
}

#[test]
fn low_vision_high_contrast_trusted_prompt_masks_all_secrets_in_spoken_and_sr_logs() {
    let mut profile = LightSensitiveProfile::high_contrast_low_vision_preset();
    profile.magnifier_pct = 300;
    profile.color_filter = ColorFilter::Deuteranopia;
    assert_eq!(profile.text_scale_pct, 200);
    assert!(profile.high_contrast_aaa);
    assert!(profile.reduced_motion);

    let mut desktop = Desktop::new(1024, 768);
    profile.apply_to_desktop(&mut desktop, true).expect("apply");
    let cfg = desktop.a11y_config();
    assert!(cfg.high_contrast);
    assert!(cfg.screen_reader);
    assert!(cfg.light_sensitive_mode);
    assert_eq!(cfg.magnifier_pct, 300);
    assert_eq!(cfg.color_filter, ColorFilter::Deuteranopia);
    assert_eq!(desktop.scale_pct(), 200);
    assert!(desktop.reduced_motion());

    let wid = desktop
        .open_window(1, String::from("Vault Unlock"), Rect::new(60, 80, 500, 360))
        .expect("window");
    let mut tree = SemanticTree::for_window("Vault Unlock", Rect::new(0, 0, 496, 320));
    let fields: [(&str, &str, &[&str]); 9] = [
        (
            "Master Password",
            "SuperSecretPass!99",
            &["focus", "set_value", "password"],
        ),
        (
            "Hardware PIN",
            "vault-pin-4821",
            &["focus", "set_value", "secret"],
        ),
        (
            "Vault Path",
            "/vault/keys/id_ed25519",
            &["focus", "set_value"],
        ),
        (
            "Provider Key",
            "sk-live-9876543210abcdef",
            &["focus", "set_value"],
        ),
        (
            "Git Token",
            "ghp_AbCdEfGhIjKlMnOpQrSt",
            &["focus", "set_value"],
        ),
        (
            "Auth Header",
            "Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            &["focus", "set_value"],
        ),
        (
            "Query String",
            "user=alice&password=hunter2",
            &["focus", "set_value"],
        ),
        (
            "Marked Field",
            "SECRET:top-secret-payload",
            &["focus", "set_value"],
        ),
        ("Public Label", "daily-notes", &["focus", "set_value"]),
    ];
    for (i, (name, val, acts)) in fields.into_iter().enumerate() {
        add_input(&mut tree, i as u32 + 1, name, val, 16 + i as i32 * 36, acts);
    }
    desktop.set_window_tree(wid, tree.clone()).expect("tree");

    let mut sr = LocalScreenReader::new();
    sr.set_captions_enabled(true);
    let spoken = sr.read_tree_in_order(A11ySurfaceKind::Login, &tree);
    assert_eq!(spoken.len(), 9);
    assert!(spoken[0].was_masked && spoken[0].announcement.contains(MASKED_INPUT_LABEL));
    assert!(!spoken[8].was_masked && spoken[8].announcement.contains("daily-notes"));

    // Cycle every control on live Desktop via Tab so Desktop::screen_reader_log records every node.
    for _ in 0..9 {
        let _ = press_key(&mut desktop, KEY_TAB);
    }

    // Show a Trusted System Prompt containing secret markers in detail lines -> must redact in speech!
    let tp = sample_trusted_request(vec![
        String::from("Path: /vault/master.key"),
        String::from("Header: Bearer tok_live_999"),
        String::from("Token: sk-proj-hidden12345"),
    ]);
    let prompt_id = desktop.show_trusted_prompt(tp.clone());
    assert!(desktop.has_trusted_prompt());
    assert!(desktop.list_windows().iter().all(|w| w.title != tp.title));
    assert!(
        desktop
            .capture_authorized_region(wid, Rect::new(60, 80, 100, 100), Rect::new(60, 80, 50, 50))
            .is_err()
    );

    let tp_cue = sr.announce_trusted_prompt(&tp).expect("tp cue");
    assert!(tp_cue.was_masked);
    assert!(tp_cue.announcement.contains(REDACTED_SECRET_LABEL));

    let forbidden_secrets = [
        "SuperSecretPass!99",
        "vault-pin-4821",
        "/vault",
        "sk-live-",
        "sk-proj-",
        "ghp_",
        "eyJhbGci",
        "hunter2",
        "top-secret-payload",
        "tok_live_999",
    ];
    for s in forbidden_secrets {
        assert!(
            sr.spoken_log().iter().all(|c| !c.announcement.contains(s)),
            "spoken leak: {s}"
        );
        assert!(
            sr.caption_log().iter().all(|c| !c.text.contains(s)),
            "caption leak: {s}"
        );
        assert!(
            desktop.screen_reader_log().iter().all(|e| {
                !e.announcement.contains(s) && !e.value.contains(s) && !e.text.contains(s)
            }),
            "desktop sr_log leak: {s}"
        );
    }

    // Hardware Escape immediately denies at t = 0 ms even before arming delay finishes.
    let _ = desktop.handle_input_with_origin(
        InputEvent::Key {
            code: KEY_ESC,
            pressed: true,
        },
        InputOrigin::Hardware,
    );
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((prompt_id, TrustedPromptDecision::Denied))
    );
    sr.clear_logs();
    assert!(sr.spoken_log().is_empty());
    assert!(sr.caption_log().is_empty());
}

#[test]
fn assistive_adapters_route_through_action_api_and_never_confirm_trusted_prompts() {
    let mut desktop = Desktop::new(1024, 768);
    let wid = desktop
        .open_window(1, String::from("Notes"), Rect::new(60, 80, 420, 260))
        .expect("window");
    let mut tree = SemanticTree::for_window("Notes", Rect::new(0, 0, 416, 224));
    let btn_id = add_button(&mut tree, 1, "Save Document", 20, &["focus", "click"]);
    desktop.set_window_tree(wid, tree).expect("tree");

    let mut sr = LocalScreenReader::new();
    sr.set_captions_enabled(true);

    let make_req = |adapter, surface, action: &str, ctrl: &str, class| AssistiveActionRequest {
        adapter,
        target_surface: surface,
        window_id: wid,
        node_id: btn_id,
        action: String::from(action),
        arg: String::new(),
        control_const: Some(String::from(ctrl)),
        action_class: class,
    };

    // Offline captions is output-only and refuses to dispatch actions.
    let mut captions = AssistiveInputAdapter::new(AssistiveAdapterKind::OfflineCaptions);
    let cap_req = make_req(
        AssistiveAdapterKind::OfflineCaptions,
        A11ySurfaceKind::Desktop,
        "click",
        "NODE_BTN_SAVE",
        ActionClass::SemanticallyInvocable,
    );
    assert_eq!(
        captions.dispatch_to_desktop(&mut desktop, &mut sr, &cap_req),
        AssistiveDispatchOutcome::Rejected {
            error: A11yBootError::ReadOnlyAdapter
        }
    );

    // Offline voice & eye-tracking adapters dispatch normal desktop actions via canonical API (Synthetic).
    let mut voice = AssistiveInputAdapter::new(AssistiveAdapterKind::OfflineVoice);
    let mut eye = AssistiveInputAdapter::new(AssistiveAdapterKind::EyeTracking);
    let mut switch = AssistiveInputAdapter::new(AssistiveAdapterKind::SwitchControl);
    assert_eq!(voice.input_origin(), InputOrigin::Synthetic);

    let save_req = make_req(
        AssistiveAdapterKind::OfflineVoice,
        A11ySurfaceKind::Desktop,
        "click",
        "NODE_BTN_SAVE",
        ActionClass::SemanticallyInvocable,
    );
    match voice.dispatch_to_desktop(&mut desktop, &mut sr, &save_req) {
        AssistiveDispatchOutcome::Dispatched {
            action_event,
            origin,
            spoken_feedback,
        } => {
            assert_eq!(action_event.node_id, btn_id);
            assert_eq!(action_event.action, "click");
            assert_eq!(origin, InputOrigin::Synthetic);
            assert!(spoken_feedback.is_some());
        }
        other => panic!("expected normal action dispatch, got {other:?}"),
    }

    // Activate an ADR-0007 Trusted System Prompt and arm it completely (>= 800 ms).
    let req = sample_trusted_request(vec![String::from("Target: /workspace/README.md")]);
    let prompt_id = desktop.show_trusted_prompt(req);
    let _ = desktop.set_trusted_prompt_clock_ms(2_000);
    assert!(desktop.trusted_prompt_state().is_armed(2_000));

    // ALL assistive adapters (voice, eye-tracking, switch) MUST be blocked from approving!
    let trusted_req = make_req(
        AssistiveAdapterKind::OfflineVoice,
        A11ySurfaceKind::TrustedPrompt,
        "confirm_trusted_prompt",
        "TRUSTED_PROMPT_ALLOW",
        ActionClass::HumanOnly,
    );
    assert!(matches!(
        voice.dispatch_to_desktop(&mut desktop, &mut sr, &trusted_req),
        AssistiveDispatchOutcome::BlockedHardwareRequired { .. }
    ));
    assert!(matches!(
        eye.attempt_trusted_prompt_key(&mut desktop, &mut sr, KEY_ENTER),
        AssistiveDispatchOutcome::BlockedHardwareRequired { .. }
    ));
    assert!(matches!(
        switch.attempt_trusted_prompt_key(&mut desktop, &mut sr, KEY_ENTER),
        AssistiveDispatchOutcome::BlockedHardwareRequired { .. }
    ));
    assert!(desktop.has_trusted_prompt());
    assert_eq!(desktop.poll_trusted_prompt_decision(), None);
    assert_eq!(voice.blocked_trusted_attempts, 1);
    assert_eq!(eye.blocked_trusted_attempts, 1);
    assert_eq!(switch.blocked_trusted_attempts, 1);

    // Only genuine InputOrigin::Hardware Enter resolves the armed Trusted System Prompt.
    let _ = desktop.handle_input_with_origin(
        InputEvent::Key {
            code: KEY_ENTER,
            pressed: true,
        },
        InputOrigin::Hardware,
    );
    assert!(!desktop.has_trusted_prompt());
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((prompt_id, TrustedPromptDecision::Approved))
    );
}

#[test]
fn clean_edition_quick_drawer_focus_list_respects_ai_ui_feature_gate() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_shell_overlay(ShellOverlayKind::QuickAccessDrawer);
    desktop.set_drawer_tab(QuickDrawerTab::AiCow);
    let items = desktop.quick_drawer_focus_ids();
    assert!(items.contains(&"cow_snapshot"));
    assert!(items.contains(&"approvals"));
    #[cfg(feature = "ai-ui")]
    assert!(items.contains(&"copilot"));
    #[cfg(not(feature = "ai-ui"))]
    assert!(!items.contains(&"copilot"));
}
