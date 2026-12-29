// SPDX-License-Identifier: Apache-2.0
//! Comprehensive `#313` (Reversible Familiar Onboarding Profiles & Multi-Layout Shortcut
//! Translator) and `#348` (6 Privilege-Independent Generations Complexity Presets) acceptance
//! tests for `rustic-ui`.
//!
//! Compiles and passes identically under both default features and Clean Edition
//! (`--no-default-features --test familiar_and_generations`).

use rustic_ui::compositor::A11yConfig;
use rustic_ui::{
    AccentPreset, BindingReviewReason, ComplexityPreset, DisclosureTier, EXPERIENCE_SCHEMA,
    EffectiveAuthorityGrant, EssentialControlKind, ExperienceError, FamiliarLayout, GRANT_READ,
    GRANT_WRITE, INSTANT_RESET_SHORTCUT, KeyboardLayout, Keymap, OnboardingKeyAction,
    OnboardingTutorial, ProtectedOperation, ReachabilitySurface, Rect, ShellLayoutMode,
    ShortcutConflictKind, ThemeMode, TopBarMode, UpgradeDefaultChange, UserExperienceState,
    UserUnrelatedPreferences, WallpaperPreset, WindowControlsSide, apply_complexity_preset,
    apply_familiar_layout, assign_custom_binding, build_surface_model, canonicalize_shortcut,
    compare_novice_and_expert_tasks, complete_files_task_keyboard, complete_recovery_flow_keyboard,
    detect_shortcut_conflict, evaluate_protected_operation, instant_reset_experience,
    merge_preferences_on_upgrade, preset_grants_privilege, preview_familiar_layout,
    reset_familiar_defaults, resolve_canonical_action, revert_last_familiar_layout,
    run_first_session_fixture, search_settings_route, set_per_user_override, shortcut_catalog,
    translate_shortcut_or_query, verify_guaranteed_reachability,
    verify_preset_authority_invariance,
};

fn sample_unrelated_prefs() -> UserUnrelatedPreferences {
    #[allow(clippy::field_reassign_with_default)]
    let a11y = {
        let mut cfg = A11yConfig::default();
        cfg.high_contrast = true;
        cfg.magnifier_pct = 150;
        cfg.screen_reader = true;
        cfg.focus_ring = true;
        cfg
    };

    UserUnrelatedPreferences {
        theme: ThemeMode::Light,
        font_size_px: 18,
        scale_pct: 150,
        a11y,
        documents: vec![
            String::from("/home/alice/notes.md"),
            String::from("/home/alice/budget-2026.csv"),
        ],
        custom_wallpaper_explicit: true,
    }
}

#[test]
fn familiar_layouts_preview_apply_preserve_branding_and_reset_reversibly() {
    let unrelated = sample_unrelated_prefs();
    let mut state = UserExperienceState::new("alice").with_unrelated(unrelated.clone());
    state.shell_config.accent = AccentPreset::EmeraldMoss;
    state.shell_config.wallpaper = WallpaperPreset::NordicFjord;

    // Preview every one of the 6 familiar profiles without mutating user state.
    for layout in FamiliarLayout::ALL {
        let preview = preview_familiar_layout(&state, layout);
        assert_eq!(preview.schema_version, EXPERIENCE_SCHEMA);
        assert_eq!(preview.current_layout, FamiliarLayout::StandardRustic);
        assert_eq!(preview.target_layout, layout);
        assert!(preview.preserves_rustic_branding);
        assert!(preview.branding_notice.contains("RusticOS"));
        assert!(preview.authority_unchanged);
        assert!(preview.reversible);
        assert_eq!(
            preview.resulting_shell_config.accent,
            AccentPreset::EmeraldMoss
        );
        assert_eq!(
            preview.resulting_shell_config.wallpaper,
            WallpaperPreset::NordicFjord
        );
        // Preview never mutates the live state.
        assert_eq!(state.familiar_layout, FamiliarLayout::StandardRustic);
    }

    // Apply TraditionalTaskbar, then Dock, verifying shell ergonomics and preserved branding.
    let applied_tb = apply_familiar_layout(&mut state, FamiliarLayout::TraditionalTaskbar);
    assert_eq!(state.familiar_layout, FamiliarLayout::TraditionalTaskbar);
    assert_eq!(state.shell_config.layout_mode, ShellLayoutMode::FullTaskbar);
    assert_eq!(state.shell_config.controls_side, WindowControlsSide::Right);
    assert!(applied_tb.preserves_rustic_branding);
    assert_eq!(state.unrelated, unrelated);

    let applied_dock = apply_familiar_layout(&mut state, FamiliarLayout::Dock);
    assert_eq!(state.familiar_layout, FamiliarLayout::Dock);
    assert_eq!(
        state.shell_config.layout_mode,
        ShellLayoutMode::FloatingDock
    );
    assert_eq!(state.shell_config.top_bar_mode, TopBarMode::AlwaysDocked);
    assert_eq!(state.shell_config.controls_side, WindowControlsSide::Left);
    assert!(applied_dock.preserves_rustic_branding);
    assert_eq!(state.shell_config.accent, AccentPreset::EmeraldMoss);
    assert_eq!(state.shell_config.wallpaper, WallpaperPreset::NordicFjord);

    // Reversible step-back returns immediately to the previous layout.
    let reverted = revert_last_familiar_layout(&mut state);
    assert_eq!(reverted, FamiliarLayout::TraditionalTaskbar);
    assert_eq!(state.familiar_layout, FamiliarLayout::TraditionalTaskbar);

    // Bind a custom shortcut, then restore defaults and confirm unrelated preferences survive.
    let bound = assign_custom_binding(&mut state, "sysmon", "Ctrl+Alt+M").unwrap();
    assert!(bound.accepted);
    assert_eq!(state.custom_bindings.len(), 1);

    let reset = reset_familiar_defaults(&mut state);
    assert_eq!(reset.restored_layout, FamiliarLayout::StandardRustic);
    assert_eq!(reset.cleared_custom_bindings, 1);
    assert!(reset.unrelated_preferences_preserved);
    assert!(reset.preserves_rustic_branding);
    assert!(reset.authority_unchanged);
    assert_eq!(state.familiar_layout, FamiliarLayout::StandardRustic);
    assert_eq!(
        state.shell_config.layout_mode,
        ShellLayoutMode::FloatingDock
    );
    assert_eq!(state.shell_config.top_bar_mode, TopBarMode::Adaptive);
    assert_eq!(state.shell_config.controls_side, WindowControlsSide::Right);
    assert!(state.custom_bindings.is_empty());
    // Unrelated theme, font size, scale, a11y config, documents, accent, and wallpaper remain intact.
    assert_eq!(state.unrelated, unrelated);
    assert_eq!(state.shell_config.accent, AccentPreset::EmeraldMoss);
    assert_eq!(state.shell_config.wallpaper, WallpaperPreset::NordicFjord);
}

#[test]
fn shortcut_translator_finds_sysmon_assigns_binding_and_protects_trusted_and_a11y_chords() {
    let unrelated = sample_unrelated_prefs();
    let mut state = UserExperienceState::new("alice").with_unrelated(unrelated.clone());
    assert!(shortcut_catalog().len() >= 10);

    // 1. Find native Task Manager (`sysmon`) from familiar `Ctrl+Shift+Esc` and legacy queries.
    let t_sysmon = translate_shortcut_or_query(&state, "Ctrl+Shift+Esc");
    assert!(t_sysmon.matched);
    assert_eq!(t_sysmon.command_id, Some("sysmon"));
    assert_eq!(t_sysmon.native_shortcut, "Super+Escape");
    assert!(t_sysmon.localized_name.contains("Task Manager"));
    assert!(!t_sysmon.safe_alternatives.is_empty());
    assert!(!t_sysmon.screen_reader_label.is_empty());

    assert_eq!(
        translate_shortcut_or_query(&state, "Win+E").command_id,
        Some("files")
    );
    assert_eq!(
        translate_shortcut_or_query(&state, "Cmd+Space").command_id,
        Some("launcher")
    );
    assert_eq!(
        translate_shortcut_or_query(&state, "Win+S").command_id,
        Some("launcher")
    );
    assert_eq!(
        translate_shortcut_or_query(&state, "PrtSc").command_id,
        Some("screenshot")
    );
    assert_eq!(
        translate_shortcut_or_query(&state, "Cmd+Shift+4").command_id,
        Some("screenshot")
    );
    assert_eq!(
        translate_shortcut_or_query(&state, "Alt+Tab").command_id,
        Some("window_switch")
    );
    assert_eq!(
        translate_shortcut_or_query(&state, "task manager").command_id,
        Some("sysmon")
    );

    // 2. Assign a conflict-free binding to `sysmon`.
    let assign_ok = assign_custom_binding(&mut state, "sysmon", "Ctrl+Alt+M").unwrap();
    assert!(assign_ok.accepted);
    assert_eq!(assign_ok.normalized_shortcut, "Ctrl+Alt+M");
    assert_eq!(assign_ok.conflict, ShortcutConflictKind::None);
    assert_eq!(
        translate_shortcut_or_query(&state, "Ctrl+Shift+Esc")
            .active_user_binding
            .as_deref(),
        Some("Ctrl+Alt+M")
    );

    // 3. Reject overriding reserved trusted system shortcuts (ADR-0007) with safe alternatives.
    for trusted_chord in ["Ctrl+Alt+Del", "Esc", "Enter", "Super+Alt+Esc", "Alt+Tab"] {
        let outcome = assign_custom_binding(&mut state, "sysmon", trusted_chord).unwrap();
        assert!(!outcome.accepted, "{trusted_chord} must NEVER be accepted");
        assert!(
            !outcome.overridable,
            "{trusted_chord} must NEVER be overridable"
        );
        assert!(
            matches!(
                outcome.conflict,
                ShortcutConflictKind::ReservedTrustedSystem {
                    adr_ref: "ADR-0007",
                    ..
                }
            ),
            "expected ReservedTrustedSystem for {trusted_chord}, got {:?}",
            outcome.conflict
        );
        assert!(!outcome.safe_alternatives.is_empty());
        assert!(outcome.screen_reader_label.contains("ADR-0007"));
        for alt in &outcome.safe_alternatives {
            assert_eq!(
                detect_shortcut_conflict(&state, alt, Some("sysmon")),
                ShortcutConflictKind::None
            );
        }
    }

    // 4. Reject overriding assistive technology shortcuts (`Super+Alt+S`, `Super+Plus`, etc.).
    for a11y_chord in ["Super+Alt+S", "Super+Plus", "Super+Minus", "Super+Alt+H"] {
        let outcome = assign_custom_binding(&mut state, "files", a11y_chord).unwrap();
        assert!(!outcome.accepted, "{a11y_chord} must stay protected");
        assert!(!outcome.overridable);
        assert!(matches!(
            outcome.conflict,
            ShortcutConflictKind::AssistiveTechnology { .. }
        ));
        assert!(!outcome.safe_alternatives.is_empty());
        assert!(!outcome.screen_reader_label.is_empty());
    }

    // 5. Detect standard app binding conflict (`Ctrl+C`) and existing custom binding conflict (`Ctrl+Alt+M`).
    let app_conflict = assign_custom_binding(&mut state, "files", "Ctrl+C").unwrap();
    assert!(!app_conflict.accepted);
    assert!(matches!(
        app_conflict.conflict,
        ShortcutConflictKind::AppBinding { .. }
    ));
    assert!(!app_conflict.safe_alternatives.is_empty());

    let custom_conflict = assign_custom_binding(&mut state, "files", "Ctrl+Alt+M").unwrap();
    assert!(!custom_conflict.accepted);
    assert!(matches!(
        custom_conflict.conflict,
        ShortcutConflictKind::AppBinding {
            ref existing_command,
            ..
        } if existing_command == "sysmon"
    ));

    // 6. Restore defaults without losing unrelated preferences.
    let reset = reset_familiar_defaults(&mut state);
    assert_eq!(reset.cleared_custom_bindings, 1);
    assert_eq!(state.unrelated, unrelated);
    assert!(state.custom_bindings.is_empty());
}

#[test]
fn multi_layout_iso_es_and_us_discoverability_conflicts_and_screen_reader_labels() {
    let mut state = UserExperienceState::new("maria");

    // Switch to Spanish ISO-ES layout.
    state.set_keyboard_layout(KeyboardLayout::IsoEs);
    assert_eq!(KeyboardLayout::IsoEs.to_compositor_keymap(), Keymap::Es);
    assert_eq!(KeyboardLayout::Us.to_compositor_keymap(), Keymap::Us);

    let es_sysmon = translate_shortcut_or_query(&state, "Ctrl+Mayus+Esc");
    assert!(es_sysmon.matched);
    assert_eq!(es_sysmon.command_id, Some("sysmon"));
    assert_eq!(es_sysmon.keyboard_layout, KeyboardLayout::IsoEs);
    assert!(es_sysmon.localized_name.contains("Monitor del sistema"));
    assert!(es_sysmon.screen_reader_label.contains("ISO-ES"));
    assert!(es_sysmon.screen_reader_label.contains("más"));

    // Spanish natural query lookup.
    let es_natural = translate_shortcut_or_query(&state, "administrador de tareas");
    assert_eq!(es_natural.command_id, Some("sysmon"));
    assert!(
        es_natural
            .localized_name
            .contains("Administrador de tareas")
    );

    // Localized Spanish PrintScreen (`ImprPant`) translates to native `screenshot`.
    let es_shot = translate_shortcut_or_query(&state, "ImprPant");
    assert_eq!(es_shot.command_id, Some("screenshot"));
    assert_eq!(es_shot.localized_native_shortcut, "ImprPant");

    // Localized Spanish reserved trusted (`Ctrl+Alt+Supr`) & assistive (`Super+Más`) conflicts.
    let es_trusted = assign_custom_binding(&mut state, "files", "Ctrl+Alt+Supr").unwrap();
    assert!(!es_trusted.accepted);
    assert!(matches!(
        es_trusted.conflict,
        ShortcutConflictKind::ReservedTrustedSystem { .. }
    ));
    assert!(es_trusted.screen_reader_label.contains("Atajo protegido"));
    assert!(es_trusted.screen_reader_label.contains("ISO-ES"));

    let es_mag = assign_custom_binding(&mut state, "files", "Super+Más").unwrap();
    assert!(!es_mag.accepted);
    assert!(matches!(
        es_mag.conflict,
        ShortcutConflictKind::AssistiveTechnology { .. }
    ));
    assert!(es_mag.screen_reader_label.contains("accesibilidad"));

    // Switch back to US ANSI layout and confirm English localization & key formatting.
    state.set_keyboard_layout(KeyboardLayout::Us);
    let us_sysmon = translate_shortcut_or_query(&state, "Ctrl+Shift+Esc");
    assert_eq!(us_sysmon.command_id, Some("sysmon"));
    assert_eq!(us_sysmon.keyboard_layout, KeyboardLayout::Us);
    assert!(us_sysmon.localized_name.contains("System Monitor"));
    assert!(us_sysmon.screen_reader_label.contains("ANSI-US"));
    assert!(us_sysmon.screen_reader_label.contains("plus"));

    // German (`De`) and French (`Fr`) canonicalization & localization work cleanly offline.
    assert_eq!(
        canonicalize_shortcut("Strg+Umschalt+Esc", KeyboardLayout::De).as_deref(),
        Some("Ctrl+Shift+Escape")
    );
    assert_eq!(
        KeyboardLayout::De.localize_shortcut("Ctrl+Shift+Delete"),
        "Strg+Umschalt+Entf"
    );
    assert_eq!(
        canonicalize_shortcut("Ctrl+Maj+Echap", KeyboardLayout::Fr).as_deref(),
        Some("Ctrl+Shift+Escape")
    );
    assert_eq!(
        KeyboardLayout::Fr.localize_shortcut("PrintScreen"),
        "ImprÉcran"
    );
}

#[test]
fn keyboard_first_onboarding_tutorial_and_first_session_fixture_complete_offline() {
    let mut tutorial = OnboardingTutorial::new(KeyboardLayout::IsoEs);
    assert_eq!(tutorial.step_index(), 0);
    assert_eq!(tutorial.total_steps(), 6);
    assert!(!tutorial.completed);

    // Build accessible semantic tree and prove keyboard focus moves across every step button.
    let mut tree = tutorial.to_semantic_tree(Rect::new(0, 0, 640, 400));
    let mut focus_order = Vec::new();
    for _ in 0..8 {
        if let Some(nid) = tree.focus_next() {
            if focus_order.contains(&nid) {
                break;
            }
            focus_order.push(nid);
        }
    }
    assert!(focus_order.len() >= 3);

    // Navigate forward, back, preview a layout, select a preset, and finish purely by keyboard.
    tutorial.handle_key(OnboardingKeyAction::Next);
    assert_eq!(tutorial.step_index(), 1);
    tutorial.handle_key(OnboardingKeyAction::SelectLayout(FamiliarLayout::Dock));
    tutorial.handle_key(OnboardingKeyAction::Back);
    assert_eq!(tutorial.step_index(), 0);
    tutorial.handle_key(OnboardingKeyAction::Next);
    tutorial.handle_key(OnboardingKeyAction::Next);
    tutorial.handle_key(OnboardingKeyAction::Next);
    tutorial.handle_key(OnboardingKeyAction::SelectPreset(
        ComplexityPreset::Advanced,
    ));
    tutorial.handle_key(OnboardingKeyAction::Next);
    tutorial.handle_key(OnboardingKeyAction::Next);
    tutorial.handle_key(OnboardingKeyAction::Activate);
    assert!(tutorial.completed);
    assert!(tutorial.keyboard_only_verified());
    assert_eq!(tutorial.previewed_layout, FamiliarLayout::Dock);
    assert_eq!(tutorial.selected_preset, ComplexityPreset::Advanced);

    // Deterministic first-session fixture proves end-to-end 0% AI keyboard onboarding.
    let report = run_first_session_fixture(
        "newcomer",
        KeyboardLayout::IsoEs,
        FamiliarLayout::TraditionalTaskbar,
    );
    assert_eq!(report.schema_version, EXPERIENCE_SCHEMA);
    assert!(report.previewed_without_mutation);
    assert_eq!(report.applied_layout, FamiliarLayout::TraditionalTaskbar);
    assert!(report.tutorial_completed_keyboard_only);
    assert_eq!(report.translated_task_manager_command, Some("sysmon"));
    assert!(report.preserves_rustic_branding);
    assert!(report.unrelated_preferences_intact);
    assert!(report.zero_ai_required);
    assert!(report.authority_unchanged);
}

#[test]
fn generations_essential_to_architect_preserves_exact_authority_and_denies_without_leaks() {
    // Structural invariant across all 6 presets.
    for preset in ComplexityPreset::ALL {
        assert!(!preset_grants_privilege(preset));
    }

    // Restricted standard account: ONLY workspace:/home/user (READ|WRITE) and service:ui (READ|WRITE).
    let restricted_grants = [
        EffectiveAuthorityGrant::new("workspace:/home/user", GRANT_READ | GRANT_WRITE),
        EffectiveAuthorityGrant::new("service:ui", GRANT_READ | GRANT_WRITE),
    ];
    let ops = [
        ProtectedOperation::InstallSignedPackage,
        ProtectedOperation::ModifyDriverDomainPolicy,
        ProtectedOperation::ReadEncryptedVault,
        ProtectedOperation::RevokeSubjectGrants,
        ProtectedOperation::SystemPowerReboot,
        ProtectedOperation::ReadOwnUserDocument,
    ];

    let report = verify_preset_authority_invariance(
        &restricted_grants,
        ComplexityPreset::Essential,
        ComplexityPreset::Architect,
        &ops,
    );
    assert!(!report.preset_grants_privilege);
    assert!(report.grants_identical);
    assert!(report.decisions_identical);
    assert!(report.zero_restricted_data_disclosed);

    // Every protected admin/vault operation is denied identically in Essential AND Architect,
    // while reading the user's own home document remains allowed identically.
    for (before, after) in report
        .decisions_before
        .iter()
        .zip(report.decisions_after.iter())
    {
        assert_eq!(before.allowed, after.allowed);
        assert_eq!(before.canonical_action, after.canonical_action);
        assert!(before.single_action_implementation);
        assert!(after.single_action_implementation);
        assert!(!before.restricted_data_disclosed);
        assert!(!after.restricted_data_disclosed);
        if before.operation == ProtectedOperation::ReadOwnUserDocument {
            assert!(before.allowed);
        } else {
            assert!(!before.allowed);
            // Denial explanations must explain unavailability without disclosing secrets.
            for msg in [&before.explanation, &after.explanation] {
                assert!(!msg.is_empty());
                assert!(!msg.contains("password="));
                assert!(!msg.contains("/vault/secret"));
                assert!(!msg.contains("sk-"));
            }
        }
    }

    // Switching across all 6 presets never escalates a single protected operation.
    for preset in ComplexityPreset::ALL {
        let res = evaluate_protected_operation(
            &restricted_grants,
            preset,
            ProtectedOperation::InstallSignedPackage,
        );
        assert!(!res.allowed);
        assert!(!res.restricted_data_disclosed);
        assert!(res.single_action_implementation);
    }
}

#[test]
fn generations_all_six_presets_keyboard_files_recovery_reachability_and_reset() {
    let unrelated = sample_unrelated_prefs();
    let mut state = UserExperienceState::new("carla").with_unrelated(unrelated.clone());
    let _ = apply_familiar_layout(&mut state, FamiliarLayout::Professional);

    // Mandatory safety/a11y controls CANNOT be hidden by per-user overrides.
    for (ctrl_id, expected_kind) in [
        (
            "settings.accessibility",
            EssentialControlKind::Accessibility,
        ),
        (
            "settings.capture_privacy",
            EssentialControlKind::ActiveCapturePrivacy,
        ),
        ("settings.recovery", EssentialControlKind::Recovery),
        (
            "settings.approvals",
            EssentialControlKind::ProtectedApprovals,
        ),
        ("files.accessibility", EssentialControlKind::Accessibility),
        (
            "files.capture_privacy",
            EssentialControlKind::ActiveCapturePrivacy,
        ),
        ("files.recovery", EssentialControlKind::Recovery),
        ("files.approvals", EssentialControlKind::ProtectedApprovals),
    ] {
        let err = set_per_user_override(&mut state, ctrl_id, false).unwrap_err();
        assert_eq!(
            err,
            ExperienceError::MandatoryControlProtected {
                control_id: ctrl_id,
                kind: expected_kind
            }
        );
    }

    // Non-essential overrides work per user (e.g. pinning Driver Domains visible in Essential).
    set_per_user_override(&mut state, "settings.driver_domains", true).unwrap();
    let essential_with_override = build_surface_model(
        ReachabilitySurface::Settings,
        ComplexityPreset::Essential,
        &state.complexity_overrides,
    );
    assert!(
        essential_with_override
            .controls
            .iter()
            .any(|c| c.control_id == "settings.driver_domains" && c.visible_by_default)
    );

    // Verify EVERY one of the 6 presets on Settings & Files, plus keyboard Files & Recovery tasks!
    let mut baseline_files_actions = None;
    let mut baseline_recovery_actions = None;
    for preset in ComplexityPreset::ALL {
        apply_complexity_preset(&mut state, preset);
        assert_eq!(state.complexity_preset, preset);

        for surface in [ReachabilitySurface::Settings, ReachabilitySurface::Files] {
            let reach =
                verify_guaranteed_reachability(surface, preset, &state.complexity_overrides);
            assert!(
                reach.all_mandatory_reachable,
                "mandatory controls unreachable on {surface:?} in {preset:?}"
            );
            assert!(reach.accessibility_reachable);
            assert!(reach.active_capture_privacy_reachable);
            assert!(reach.recovery_reachable);
            assert!(reach.protected_approvals_reachable);
            assert!(reach.single_action_implementation);
            assert!(reach.keyboard_focus_steps >= 4);
        }

        // Complete Files task strictly via keyboard across all 6 presets -> exact same actions!
        let files_run = complete_files_task_keyboard(preset, &state.complexity_overrides);
        assert!(files_run.completed);
        assert!(files_run.single_action_implementation);
        assert_eq!(
            files_run.invoked_canonical_actions,
            vec!["vfs.list", "vfs.mkdir", "vfs.rename"]
        );
        if let Some(ref base) = baseline_files_actions {
            assert_eq!(&files_run.invoked_canonical_actions, base);
        } else {
            baseline_files_actions = Some(files_run.invoked_canonical_actions);
        }

        // Complete Recovery flow strictly via keyboard across all 6 presets -> exact same actions!
        let recovery_run = complete_recovery_flow_keyboard(preset, &state.complexity_overrides);
        assert!(recovery_run.completed);
        assert!(recovery_run.single_action_implementation);
        assert_eq!(
            recovery_run.invoked_canonical_actions,
            vec!["snap.rollback", "approval.list"]
        );
        if let Some(ref base) = baseline_recovery_actions {
            assert_eq!(&recovery_run.invoked_canonical_actions, base);
        } else {
            baseline_recovery_actions = Some(recovery_run.invoked_canonical_actions);
        }

        // Single underlying canonical action identity holds across all presets.
        assert_eq!(
            resolve_canonical_action(preset, "settings.driver_domains"),
            Some("sys.driver_domains")
        );
    }

    // Searchable route finds less-common settings even under `Essential`.
    let routes = search_settings_route(
        ComplexityPreset::Essential,
        "driver domains",
        KeyboardLayout::IsoEs,
    );
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].canonical_action, "sys.driver_domains");
    assert_eq!(
        routes[0].disclosure_in_active_preset,
        DisclosureTier::SearchableOnly
    );
    assert!(routes[0].keyboard_route.contains("Ctrl+K"));

    // Novice vs Expert comparison metrics prove progressive disclosure without privilege drift.
    let cmp = compare_novice_and_expert_tasks();
    assert!(cmp.essential_visible_settings_controls < cmp.architect_visible_settings_controls);
    assert!(cmp.essential_plain_explanations_shown);
    assert!(cmp.architect_inline_rbus_ids_shown);
    assert!(cmp.architect_expert_setting_hops <= cmp.essential_expert_setting_hops);
    assert!(cmp.same_underlying_action_impl);
    assert!(cmp.same_authority_envelope);
    assert!(cmp.both_keyboard_completable);

    // Instant reset shortcut (`Super+Alt+0`) + familiar reset restore defaults without losing documents!
    assert_eq!(instant_reset_experience(&mut state), INSTANT_RESET_SHORTCUT);
    assert_eq!(state.complexity_preset, ComplexityPreset::Standard);
    assert!(state.complexity_overrides.is_empty());
    let reset_fam = reset_familiar_defaults(&mut state);
    assert_eq!(reset_fam.restored_layout, FamiliarLayout::StandardRustic);
    assert_eq!(state.unrelated, unrelated);
    assert_eq!(
        state.unrelated.documents,
        vec![
            String::from("/home/alice/notes.md"),
            String::from("/home/alice/budget-2026.csv")
        ]
    );
}

#[test]
fn versioned_preference_upgrade_preserves_overrides_and_flags_conflicting_bindings() {
    let unrelated = sample_unrelated_prefs();
    let mut state = UserExperienceState::new("diego").with_unrelated(unrelated.clone());
    state.set_keyboard_layout(KeyboardLayout::IsoEs);
    let _ = apply_familiar_layout(&mut state, FamiliarLayout::Dock);
    apply_complexity_preset(&mut state, ComplexityPreset::Developer);
    set_per_user_override(&mut state, "settings.driver_domains", true).unwrap();

    // Explicit user customizations:
    // 1. `files` -> `Ctrl+Alt+M` (clean, stays preserved without review)
    // 2. `sysmon` -> `Ctrl+Alt+K` (collides with updated default in v2 -> preserved + flagged)
    // 3. `terminal` -> `Ctrl+Alt+J` (collides with newly reserved ADR-0007 shortcut in v2 -> quarantined + flagged)
    assert!(
        assign_custom_binding(&mut state, "files", "Ctrl+Alt+M")
            .unwrap()
            .accepted
    );
    assert!(
        assign_custom_binding(&mut state, "sysmon", "Ctrl+Alt+K")
            .unwrap()
            .accepted
    );
    assert!(
        assign_custom_binding(&mut state, "terminal", "Ctrl+Alt+J")
            .unwrap()
            .accepted
    );

    let upgrade_changes = [
        UpgradeDefaultChange {
            command_id: String::from("launcher"),
            new_default_shortcut: String::from("Ctrl+Alt+K"),
            newly_reserved_trusted: false,
        },
        UpgradeDefaultChange {
            command_id: String::from("trusted_rescue_break"),
            new_default_shortcut: String::from("Ctrl+Alt+J"),
            newly_reserved_trusted: true,
        },
    ];

    let report = merge_preferences_on_upgrade(&mut state, 2, &upgrade_changes).unwrap();
    assert_eq!(report.from_version, 1);
    assert_eq!(report.to_version, 2);
    assert_eq!(report.schema_id, EXPERIENCE_SCHEMA);
    assert_eq!(report.preserved_layout, FamiliarLayout::Dock);
    assert_eq!(report.preserved_preset, ComplexityPreset::Developer);
    assert!(report.preserved_unrelated_prefs);
    assert_eq!(state.unrelated, unrelated);
    assert_eq!(report.preserved_complexity_overrides.len(), 1);
    assert_eq!(report.quarantined_reserved_conflicts, 1);

    // Clean binding (`files`) and non-reserved colliding binding (`sysmon`) are preserved;
    // newly reserved trusted collision (`terminal`) is quarantined.
    assert_eq!(state.custom_bindings.len(), 2);
    assert!(state.custom_binding_for("files").is_some());
    assert!(state.custom_binding_for("sysmon").is_some());
    assert!(state.custom_binding_for("terminal").is_none());

    assert_eq!(report.bindings_requiring_review.len(), 2);
    let sysmon_review = report
        .bindings_requiring_review
        .iter()
        .find(|r| r.command_id == "sysmon")
        .expect("sysmon flagged for review");
    assert!(!sysmon_review.quarantined);
    assert!(matches!(
        sysmon_review.reason,
        BindingReviewReason::CollidesWithUpdatedDefault { ref new_default_command }
            if new_default_command == "launcher"
    ));
    assert!(!sysmon_review.safe_alternatives.is_empty());

    let term_review = report
        .bindings_requiring_review
        .iter()
        .find(|r| r.command_id == "terminal")
        .expect("terminal quarantined for ADR-0007 review");
    assert!(term_review.quarantined);
    assert!(matches!(
        term_review.reason,
        BindingReviewReason::CollidesWithNewReservedTrusted {
            adr_ref: "ADR-0007",
            ..
        }
    ));
    assert!(!term_review.safe_alternatives.is_empty());

    // Downgrading schema versions fails closed.
    let downgrade_err = merge_preferences_on_upgrade(&mut state, 1, &[]).unwrap_err();
    assert_eq!(
        downgrade_err,
        ExperienceError::UnsupportedSchemaVersion {
            found: 2,
            target: 1
        }
    );
}
