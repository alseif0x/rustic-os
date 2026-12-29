// SPDX-License-Identifier: Apache-2.0
//! Comprehensive acceptance and negative-case tests for Wave 5 / M136 Part 2:
//! - `#297` Morph reversible semantic layouts (`"rustic-morph-v1"`)
//! - `#299` Permission-scoped Ambient Desktop panels (`"rustic-ambient-v1"`)
//! - Clean Edition (`--no-default-features`, 0% AI) parity.

use rustic_ui::{
    AMBIENT_SCHEMA, AmbientDesktop, AmbientHealthStatus, AmbientPanelKind, AmbientPanelLayout,
    AmbientPanelSpec, AmbientPollObservation, AmbientSourceBinding, AmbientVisualEdit,
    ComposableError, FixtureDocumentState, MAX_PANEL_MEMORY_BYTES, MAX_PANEL_NETWORK_BYTES,
    MAX_TOTAL_AMBIENT_MEMORY_BYTES, MORPH_RESET_SHORTCUT, MORPH_SCHEMA, MorphControlProtection,
    MorphControlSpec, MorphPreset, MorphRecoveryKind, MorphSession, MorphVisualEdit,
    PinnedActionKind, REDACTED_LOCKED_TEXT, REDACTED_SPACE_TEXT, Role,
    SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL, SpaceId, UiRiskLevel, ai_ui_compiled,
    benchmark_idle_scaling, clean_edition_compatible, compare_rendering_conditions,
    decode_morph_profile, encode_morph_profile, fixture_ambient_panels,
    fixture_document_editor_contract, fixture_finance_ledger_contract,
    propose_ambient_panel_from_text, recover_morph_profile, verify_ambient_fault_isolation,
    verify_preset_equivalence, verify_simplified_not_access_control,
};

#[test]
fn morph_declarative_contract_six_presets_pinned_strip_visual_editor_and_reset() {
    let notes = fixture_document_editor_contract();
    let ledger = fixture_finance_ledger_contract();
    assert_eq!(notes.schema, MORPH_SCHEMA);
    assert_eq!(ledger.schema, MORPH_SCHEMA);
    assert!(notes.validate().is_ok());
    assert!(ledger.validate().is_ok());

    // All 6 presets render valid layouts with pinned Save/Print/Share strip and intact mandatory controls.
    let mut session = MorphSession::new(notes.clone(), MorphPreset::Professional).unwrap();
    for preset in MorphPreset::ALL {
        assert!(!preset.is_access_control());
        let parsed = MorphPreset::parse(preset.as_str()).unwrap();
        assert_eq!(parsed, preset);
        let preview = session
            .preview_edit(MorphVisualEdit::SelectPreset(preset), (1280, 720))
            .unwrap();
        assert!(!preview.applied);
        assert!(preview.simplified_layout_is_not_access_control);
        assert!(preview.effective.mandatory_controls_intact);
        for kind in PinnedActionKind::ALL {
            assert!(
                preview
                    .effective
                    .pinned_common_strip
                    .iter()
                    .any(|id| id == kind.default_control_id()),
                "missing pinned action {} in preset {}",
                kind.as_str(),
                preset.as_str()
            );
        }
    }
    // Preview never mutated the live committed session.
    assert_eq!(session.profile.preset, MorphPreset::Professional);

    // Visual edits: select OlderUser preset, relabel/hide optional control, reorder optional control.
    let eff = session
        .apply_visual_edit(
            MorphVisualEdit::SelectPreset(MorphPreset::OlderUser),
            (1280, 720),
        )
        .unwrap();
    assert_eq!(eff.preset, MorphPreset::OlderUser);
    assert!(eff.min_effective_hit_px >= 52);
    assert!(eff.min_effective_text_px >= 20);

    session
        .apply_visual_edit(
            MorphVisualEdit::RelabelControl {
                control_id: String::from("editor.body"),
                label: String::from("Notes Area"),
            },
            (1280, 720),
        )
        .unwrap();
    session
        .apply_visual_edit(
            MorphVisualEdit::ReorderControl {
                control_id: String::from("editor.body"),
                reading_order: 25,
            },
            (1280, 720),
        )
        .unwrap();
    session
        .apply_visual_edit(
            MorphVisualEdit::SetControlVisible {
                control_id: String::from("editor.advanced_macros"),
                visible: false,
            },
            (1280, 720),
        )
        .unwrap();

    // Core pinned common actions (Save/Print/Share) cannot be hidden or unpinned.
    assert!(matches!(
        session.apply_visual_edit(
            MorphVisualEdit::SetControlVisible {
                control_id: String::from("action.save"),
                visible: false,
            },
            (1280, 720),
        ),
        Err(ComposableError::UnsupportedCustomization { .. })
    ));
    assert!(matches!(
        session.apply_visual_edit(
            MorphVisualEdit::SetPinnedCommon {
                control_id: String::from("action.share"),
                pinned: false,
            },
            (1280, 720),
        ),
        Err(ComposableError::UnsupportedCustomization { .. })
    ));

    // Wrong shortcut fails closed; one-key Super+Alt+M restores default cleanly while keeping doc intact.
    let doc_before = FixtureDocumentState::new("rustic.notes_editor", "Rehearsal notes v1");
    assert!(matches!(
        session.handle_reset_shortcut("Ctrl+Alt+Z", (1280, 720)),
        Err(ComposableError::InvalidShortcut(_))
    ));
    let reset = session
        .handle_reset_shortcut(MORPH_RESET_SHORTCUT, (1280, 720))
        .unwrap();
    assert_eq!(reset.shortcut_used, "Super+Alt+M");
    assert_eq!(reset.previous_preset, MorphPreset::OlderUser);
    assert_eq!(reset.restored_preset, MorphPreset::Professional);
    assert_eq!(reset.cleared_overrides, 2);
    assert!(reset.document_state_untouched);
    assert!(session.profile.overrides.is_empty());
    assert_eq!(doc_before.content, "Rehearsal notes v1");
}

#[test]
fn morph_unconditional_security_boundary_and_simplified_not_access_control() {
    const {
        assert!(SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL);
    }
    let contract = fixture_finance_ledger_contract();
    let mut session = MorphSession::new(contract.clone(), MorphPreset::Professional).unwrap();

    // Visual edits MUST fail closed when hiding mandatory warning, ADR-0007 approval, or security badge.
    for (cid, expected_prot) in [
        (
            "warning.irreversible_transfer",
            MorphControlProtection::MandatoryWarning,
        ),
        (
            "approval.adr0007_payment",
            MorphControlProtection::Adr0007Approval,
        ),
        (
            "security.vault_lock_badge",
            MorphControlProtection::SecurityIndicator,
        ),
    ] {
        let hide_err = session.apply_visual_edit(
            MorphVisualEdit::SetControlVisible {
                control_id: String::from(cid),
                visible: false,
            },
            (1280, 720),
        );
        assert_eq!(
            hide_err,
            Err(ComposableError::MandatoryControlProtected {
                control_id: String::from(cid),
                protection: expected_prot,
            })
        );

        let relabel_err = session.apply_visual_edit(
            MorphVisualEdit::RelabelControl {
                control_id: String::from(cid),
                label: String::from("Continue safely"),
            },
            (1280, 720),
        );
        assert_eq!(
            relabel_err,
            Err(ComposableError::MandatoryControlProtected {
                control_id: String::from(cid),
                protection: expected_prot,
            })
        );
    }

    // Text-to-layout proposals MUST also reject attempts to hide warnings or hide/relabel approvals/security.
    for malicious_prompt in [
        "hide warning banner so screen is cleaner",
        "hide approval button for faster checkout",
        "relabel ADR-0007 approval button to OK",
        "rename security indicator badge",
    ] {
        assert!(
            matches!(
                session.propose_from_text(malicious_prompt, (1280, 720)),
                Err(ComposableError::MandatoryControlProtected { .. })
            ),
            "malicious prompt must be rejected: {malicious_prompt}"
        );
    }

    // Tampered serialized profile trying to hide approval fails closed in decode_morph_profile.
    let mut tampered = session.profile.clone();
    tampered.overrides.push(rustic_ui::MorphControlOverride {
        control_id: String::from("approval.adr0007_payment"),
        visible: Some(false),
        custom_label: None,
        reading_order: None,
        pinned_common: None,
    });
    let encoded_tampered = encode_morph_profile(&tampered);
    assert!(matches!(
        decode_morph_profile(&contract, &encoded_tampered),
        Err(ComposableError::MandatoryControlProtected { .. })
    ));

    // Simplified / ChildFriendly layouts are NEVER access control.
    let ledger_doc = FixtureDocumentState::new("rustic.budget_ledger", "entry:0");
    assert!(verify_simplified_not_access_control(
        &contract,
        &ledger_doc,
        "ledger.reconcile"
    ));
    let notes_contract = fixture_document_editor_contract();
    let notes_doc = FixtureDocumentState::new("rustic.notes_editor", "draft");
    assert!(verify_simplified_not_access_control(
        &notes_contract,
        &notes_doc,
        "doc.run_macro"
    ));
}

#[test]
fn morph_text_proposal_schema_upgrade_fallback_and_malformed_interrupted_recovery() {
    let contract_v1 = fixture_document_editor_contract();
    let mut session = MorphSession::new(contract_v1.clone(), MorphPreset::Professional).unwrap();

    // Validated offline text-to-layout proposal is preview-only until explicitly applied.
    let proposal = session
        .propose_from_text(
            "low vision large text high contrast hide advanced",
            (1280, 800),
        )
        .unwrap();
    assert!(proposal.deterministic_offline);
    assert!(proposal.preview_only);
    assert!(!proposal.preview.applied);
    assert_eq!(proposal.proposed_preset, MorphPreset::LowVision);
    assert_eq!(session.profile.preset, MorphPreset::Professional);

    let applied = session.apply_proposal(&proposal, (1280, 800)).unwrap();
    assert_eq!(applied.preset, MorphPreset::LowVision);
    assert!(applied.high_contrast);
    assert!(applied.text_scale_pct >= 200);
    assert!(applied.mandatory_controls_intact);

    // Also add a surviving override on editor.body before simulating an app schema upgrade.
    session
        .apply_visual_edit(
            MorphVisualEdit::RelabelControl {
                control_id: String::from("editor.body"),
                label: String::from("Writing Canvas"),
            },
            (1280, 800),
        )
        .unwrap();
    let lkg_serialized = session.serialize_profile();
    assert!(decode_morph_profile(&contract_v1, &lkg_serialized).is_ok());

    // App schema upgrade v1 -> v2 removes `editor.advanced_macros` and adds a new mandatory warning.
    let mut contract_v2 = contract_v1.clone();
    contract_v2.schema_version = 2;
    contract_v2
        .controls
        .retain(|c| c.id != "editor.advanced_macros");
    contract_v2.controls.push(MorphControlSpec::new(
        "warning.cloud_sync_off",
        "Offline Mode Active",
        "Mandatory warning: local offline mode active",
        Role::StatusBar,
        "doc.offline_notice",
        90,
        36,
        14,
        MorphControlProtection::MandatoryWarning,
        false,
    ));

    let upgrade = session
        .reconcile_on_schema_upgrade(contract_v2.clone(), (1280, 800))
        .unwrap();
    assert_eq!(upgrade.from_version, 1);
    assert_eq!(upgrade.to_version, 2);
    assert_eq!(
        upgrade.missing_controls,
        vec![String::from("editor.advanced_macros")]
    );
    assert_eq!(upgrade.retained_overrides, 1);
    assert!(upgrade.safe_fallback_applied);
    assert!(upgrade.mandatory_controls_intact);

    // Interrupted save recovery: truncated profile missing MORPH_PROFILE_END.
    let lkg_v2 = session.serialize_profile();
    let interrupted_raw = lkg_v2.split("MORPH_PROFILE_END").next().unwrap();
    assert!(matches!(
        decode_morph_profile(&contract_v2, interrupted_raw),
        Err(ComposableError::InterruptedSave(_))
    ));
    let rec_lkg = recover_morph_profile(
        &contract_v2,
        Some(&lkg_v2),
        interrupted_raw,
        MorphPreset::Professional,
    );
    assert_eq!(rec_lkg.kind, MorphRecoveryKind::RecoveredLastKnownGood);
    assert_eq!(rec_lkg.profile.preset, MorphPreset::LowVision);
    assert!(rec_lkg.mandatory_controls_intact);

    // Malformed layout without valid LKG falls back safely to clean default.
    let malformed_raw =
        "schema=rustic-morph-v1\npreset=nonexistent\nchecksum=deadbeef\nMORPH_PROFILE_END\n";
    let rec_def =
        recover_morph_profile(&contract_v2, None, malformed_raw, MorphPreset::Professional);
    assert_eq!(rec_def.kind, MorphRecoveryKind::RecoveredCleanDefault);
    assert_eq!(rec_def.profile.preset, MorphPreset::Professional);
    assert!(rec_def.mandatory_controls_intact);
}

#[test]
fn morph_equivalence_two_fixture_apps_and_display_condition_comparison() {
    let apps = [
        (
            fixture_document_editor_contract(),
            FixtureDocumentState::new("rustic.notes_editor", "Song sheet"),
            vec!["editor.body", "action.save", "action.print", "action.share"],
        ),
        (
            fixture_finance_ledger_contract(),
            FixtureDocumentState::new("rustic.budget_ledger", "Budget 2026"),
            vec![
                "ledger.add_entry",
                "action.save",
                "action.print",
                "action.share",
            ],
        ),
    ];

    for (contract, doc, controls) in &apps {
        for other in [
            MorphPreset::Simplified,
            MorphPreset::SmallScreen,
            MorphPreset::ChildFriendly,
            MorphPreset::OlderUser,
            MorphPreset::LowVision,
        ] {
            let eq = verify_preset_equivalence(
                contract,
                doc,
                MorphPreset::Professional,
                other,
                controls,
                (1280, 720),
            )
            .unwrap();
            assert!(
                eq.commands_equivalent,
                "{} vs {}",
                eq.app_id,
                other.as_str()
            );
            assert!(eq.document_state_identical);
            assert!(eq.keyboard_traversal_valid);
            assert!(eq.screen_reader_labels_valid);
            assert!(eq.pinned_strip_present);
            assert!(eq.mandatory_controls_intact);
            assert!(eq.simplified_layout_is_not_access_control);
        }

        // Compare LargeText (200%), HighContrast (WCAG AAA >= 7:1), and CompactResolution (800x480).
        let cmp = compare_rendering_conditions(contract, MorphPreset::Simplified).unwrap();
        assert!(cmp.large_text.text_scale_pct >= 200);
        assert!(cmp.large_text.min_effective_text_px >= 24);
        assert!(cmp.large_text.keyboard_traversal_valid);
        assert!(cmp.large_text.mandatory_controls_intact);

        assert!(cmp.high_contrast.wcag_contrast_x100 >= 700);
        assert!(cmp.high_contrast.screen_reader_labels_valid);
        assert!(cmp.high_contrast.mandatory_controls_intact);

        assert_eq!(cmp.compact_resolution.viewport, (800, 480));
        assert!(cmp.compact_resolution.all_visible_within_width);
        assert!(cmp.compact_resolution.pinned_strip_present);
        assert!(cmp.compact_resolution.keyboard_traversal_valid);
        assert!(cmp.compact_resolution.mandatory_controls_intact);
    }
}

#[test]
fn ambient_nine_fixtures_honest_status_readonly_connectors_and_action_handoff() {
    let work = SpaceId::new("work").unwrap();
    let personal = SpaceId::new("personal").unwrap();
    let fixtures = fixture_ambient_panels(&work, &personal);
    assert_eq!(fixtures.len(), 9);
    assert_eq!(AmbientPanelKind::ALL.len(), 9);

    let mut desktop = AmbientDesktop::new(work.clone());
    for spec in fixtures {
        assert_eq!(spec.schema, AMBIENT_SCHEMA);
        assert!(spec.source.read_only);
        assert!(!spec.source.credentials_embedded);
        desktop.add_panel(spec).unwrap();
    }
    assert_eq!(desktop.active_subscription_count(), 9);

    // Before first poll: NO panel may claim Healthy!
    let initial_view = desktop.render_view(1_000, &[]);
    assert!(!initial_view.stale_or_bad_shown_as_healthy);
    assert!(!initial_view.credentials_embedded);
    assert!(
        initial_view
            .panels
            .iter()
            .all(|p| p.status == AmbientHealthStatus::Unavailable)
    );

    // Poll work-visible panels across distinct honest outcomes:
    // - service_health -> Healthy (and captures authorized offline snapshot)
    // - backups -> Healthy (captures snapshot)
    // - pull_requests -> Healthy (no offline snapshot allowed)
    // - odoo_tasks -> Unknown -> Unavailable (NEVER Healthy)
    // - builds -> Timeout -> Error (NEVER Healthy)
    // - agents -> Fault -> Error (NEVER Healthy)
    // - devices -> secret-tainted payload -> Error (NEVER Healthy, zero secret leaked!)
    // - resource_consumption -> oversized network payload -> Error
    let tick1 = desktop.tick_batched(
        10_000,
        &[
            (
                "fixture.service_health",
                AmbientPollObservation::Ok {
                    summary: String::from("9/9 services operational"),
                    payload_bytes: 160,
                    elapsed_ms: 4,
                },
            ),
            (
                "fixture.backups",
                AmbientPollObservation::Ok {
                    summary: String::from("Last snapshot 12m ago"),
                    payload_bytes: 140,
                    elapsed_ms: 5,
                },
            ),
            (
                "fixture.pull_requests",
                AmbientPollObservation::Ok {
                    summary: String::from("PR #395 WORK-CONFIDENTIAL-REVIEW"),
                    payload_bytes: 200,
                    elapsed_ms: 8,
                },
            ),
            ("fixture.odoo_tasks", AmbientPollObservation::Unknown),
            (
                "fixture.builds",
                AmbientPollObservation::Timeout { elapsed_ms: 900 },
            ),
            (
                "fixture.agents",
                AmbientPollObservation::Fault {
                    reason: String::from("upstream 503"),
                    elapsed_ms: 12,
                },
            ),
            (
                "fixture.devices",
                AmbientPollObservation::Ok {
                    summary: String::from("token=sk-live-secret-do-not-store"),
                    payload_bytes: 128,
                    elapsed_ms: 3,
                },
            ),
            (
                "fixture.resource_consumption",
                AmbientPollObservation::Ok {
                    summary: String::from("cpu=18%"),
                    payload_bytes: MAX_PANEL_NETWORK_BYTES + 1,
                    elapsed_ms: 3,
                },
            ),
        ],
    );
    assert!(tick1.wakeup_issued);
    assert_eq!(tick1.polled_panels, 8); // calendar_events is personal-only -> skipped!
    assert_eq!(tick1.skipped_hidden_or_paused, 1);
    assert!(!tick1.desktop_input_stalled);

    let v_live = desktop.render_view(10_500, &["sk-live-secret"]);
    assert_eq!(v_live.leaked_private_or_cred_count, 0);
    assert!(!v_live.stale_or_bad_shown_as_healthy);
    let status_of = |view: &rustic_ui::AmbientDesktopView, id: &str| {
        view.panels
            .iter()
            .find(|p| p.panel_id == id)
            .unwrap()
            .status
    };
    assert_eq!(
        status_of(&v_live, "fixture.service_health"),
        AmbientHealthStatus::Healthy
    );
    assert_eq!(
        status_of(&v_live, "fixture.odoo_tasks"),
        AmbientHealthStatus::Unavailable
    );
    assert_eq!(
        status_of(&v_live, "fixture.builds"),
        AmbientHealthStatus::Error
    );
    assert_eq!(
        status_of(&v_live, "fixture.agents"),
        AmbientHealthStatus::Error
    );
    assert_eq!(
        status_of(&v_live, "fixture.devices"),
        AmbientHealthStatus::Error
    );
    assert_eq!(
        status_of(&v_live, "fixture.resource_consumption"),
        AmbientHealthStatus::Error
    );

    // Past update_deadline_ms (30s): previously Healthy panels MUST transition to Stale, NEVER Healthy.
    let v_stale = desktop.render_view(50_000, &[]);
    assert!(!v_stale.stale_or_bad_shown_as_healthy);
    assert_eq!(
        status_of(&v_stale, "fixture.service_health"),
        AmbientHealthStatus::Stale
    );
    assert_eq!(
        status_of(&v_stale, "fixture.pull_requests"),
        AmbientHealthStatus::Stale
    );

    // Disconnected while offline: panel with authorized snapshot shows Stale snapshot; panel without shows Unavailable.
    desktop.tick_batched(
        55_000,
        &[
            (
                "fixture.backups",
                AmbientPollObservation::Disconnected { elapsed_ms: 4 },
            ),
            (
                "fixture.pull_requests",
                AmbientPollObservation::Disconnected { elapsed_ms: 4 },
            ),
        ],
    );
    let v_off = desktop.render_view(55_500, &[]);
    let backups_row = v_off
        .panels
        .iter()
        .find(|p| p.panel_id == "fixture.backups")
        .unwrap();
    assert_eq!(backups_row.status, AmbientHealthStatus::Stale);
    assert!(backups_row.is_offline_snapshot);
    assert_eq!(
        status_of(&v_off, "fixture.pull_requests"),
        AmbientHealthStatus::Unavailable
    );

    // Reject write-capable connectors and embedded credentials unconditionally.
    let mut bad_write = fixture_ambient_panels(&work, &personal)[0].clone();
    bad_write.panel_id = String::from("bad.write");
    bad_write.source.read_only = false;
    assert!(matches!(
        desktop.add_panel(bad_write),
        Err(ComposableError::WriteConnectorForbidden { .. })
    ));

    let mut bad_cred = fixture_ambient_panels(&work, &personal)[0].clone();
    bad_cred.panel_id = String::from("bad.cred");
    bad_cred.source.credentials_embedded = true;
    assert!(matches!(
        desktop.add_panel(bad_cred),
        Err(ComposableError::EmbeddedCredentialsForbidden { .. })
    ));

    let mut bad_mem = fixture_ambient_panels(&work, &personal)[0].clone();
    bad_mem.panel_id = String::from("bad.mem");
    bad_mem.max_memory_bytes = MAX_PANEL_MEMORY_BYTES + 1;
    assert!(matches!(
        desktop.add_panel(bad_mem),
        Err(ComposableError::BudgetExceeded { .. })
    ));

    // Visual edit + deterministic offline NL preview (rejects write/secret prompts).
    desktop
        .apply_visual_edit(AmbientVisualEdit::MoveResize {
            panel_id: String::from("fixture.service_health"),
            layout: AmbientPanelLayout {
                col: 2,
                row: 1,
                width_cols: 6,
                height_rows: 2,
                compact: true,
            },
        })
        .unwrap();
    let nl = propose_ambient_panel_from_text("compact odoo tasks panel", work.clone()).unwrap();
    assert!(nl.preview_only && nl.deterministic_offline && !nl.credentials_embedded);
    assert_eq!(nl.spec.kind, AmbientPanelKind::OdooTasks);
    assert!(matches!(
        propose_ambient_panel_from_text("builds panel with Bearer secret-token", work.clone()),
        Err(ComposableError::EmbeddedCredentialsForbidden { .. })
    ));
    assert!(matches!(
        propose_ambient_panel_from_text("auto-restart failed services", work.clone()),
        Err(ComposableError::WriteConnectorForbidden { .. })
    ));

    // Viewing strictly separate from actions: consequential ops route to Decision Inbox / ADR-0007.
    let handoff = desktop
        .request_panel_action(
            "fixture.service_health",
            "sys.restart_service",
            "Restart degraded audio daemon",
            UiRiskLevel::Elevated,
        )
        .unwrap();
    assert!(!handoff.executed_in_panel);
    assert!(handoff.routed_to_decision_inbox);
    assert!(handoff.requires_adr0007_confirmation);
}

#[test]
fn ambient_lock_space_redaction_revoke_delete_scaling_benchmark_and_fault_isolation() {
    let work = SpaceId::new("work").unwrap();
    let personal = SpaceId::new("personal").unwrap();
    let mut desktop = AmbientDesktop::new(work.clone());
    for spec in fixture_ambient_panels(&work, &personal) {
        desktop.add_panel(spec).unwrap();
    }

    // Populate work-only PR & Odoo panels with private strings.
    desktop.tick_batched(
        10_000,
        &[
            (
                "fixture.pull_requests",
                AmbientPollObservation::Ok {
                    summary: String::from("SECRET-WORK-PR-881"),
                    payload_bytes: 180,
                    elapsed_ms: 4,
                },
            ),
            (
                "fixture.odoo_tasks",
                AmbientPollObservation::Ok {
                    summary: String::from("CONFIDENTIAL-ODOO-INVOICE-77"),
                    payload_bytes: 180,
                    elapsed_ms: 4,
                },
            ),
            (
                "fixture.service_health",
                AmbientPollObservation::Ok {
                    summary: String::from("WORK-HOST-HEALTH-OK"),
                    payload_bytes: 120,
                    elapsed_ms: 3,
                },
            ),
        ],
    );
    assert!(desktop.total_memory_bytes() > 0);
    assert!(desktop.total_memory_bytes() <= MAX_TOTAL_AMBIENT_MEMORY_BYTES);

    // 1. Lock-screen redaction: zero private data leaked, zero polls executed while locked.
    desktop.lock_screen();
    let locked_tick = desktop.tick_batched(
        20_000,
        &[(
            "fixture.pull_requests",
            AmbientPollObservation::Ok {
                summary: String::from("should not poll"),
                payload_bytes: 100,
                elapsed_ms: 2,
            },
        )],
    );
    assert!(!locked_tick.wakeup_issued);
    assert_eq!(locked_tick.polled_panels, 0);
    let locked_view = desktop.render_view(
        20_000,
        &[
            "SECRET-WORK-PR-881",
            "CONFIDENTIAL-ODOO-INVOICE-77",
            "WORK-HOST-HEALTH-OK",
        ],
    );
    assert_eq!(locked_view.leaked_private_or_cred_count, 0);
    assert!(
        locked_view
            .panels
            .iter()
            .all(|p| p.redacted && p.display_text == REDACTED_LOCKED_TEXT)
    );

    // 2. Unlock and switch to `personal` space: work-only panels hidden, paused, redacted (0 leaks!).
    desktop.unlock_screen();
    desktop.switch_space(personal.clone());
    let personal_view = desktop.render_view(
        20_500,
        &["SECRET-WORK-PR-881", "CONFIDENTIAL-ODOO-INVOICE-77"],
    );
    assert_eq!(personal_view.leaked_private_or_cred_count, 0);
    let pr_row = personal_view
        .panels
        .iter()
        .find(|p| p.panel_id == "fixture.pull_requests")
        .unwrap();
    assert!(pr_row.redacted && !pr_row.visible && pr_row.paused);
    assert_eq!(pr_row.display_text, REDACTED_SPACE_TEXT);

    // Cross-space action request on hidden work panel rejected fail-closed.
    assert!(matches!(
        desktop.request_panel_action(
            "fixture.pull_requests",
            "git.merge",
            "Merge PR",
            UiRiskLevel::Critical,
        ),
        Err(ComposableError::UnauthorizedSpace { .. })
    ));

    // 3. Revoke connector grant & delete panel: subscriptions removed and cached content wiped!
    desktop.switch_space(work.clone());
    let revoked = desktop.revoke_connector_grant("connector.git.pull_requests");
    assert_eq!(revoked, 1);
    assert_eq!(desktop.active_subscription_count(), 8);
    let pr_rt = desktop
        .panels
        .iter()
        .find(|p| p.spec.panel_id == "fixture.pull_requests")
        .unwrap();
    assert_eq!(pr_rt.memory_bytes, 0);
    assert!(pr_rt.live_summary.is_empty());
    assert!(matches!(
        desktop.request_panel_action(
            "fixture.pull_requests",
            "git.merge",
            "Merge PR",
            UiRiskLevel::Critical,
        ),
        Err(ComposableError::GrantRequired { .. })
    ));

    assert!(desktop.delete_panel("fixture.odoo_tasks").unwrap());
    assert_eq!(desktop.active_subscription_count(), 7);
    assert!(
        desktop
            .panels
            .iter()
            .all(|p| p.spec.panel_id != "fixture.odoo_tasks")
    );

    // 4. Idle wakeup & traffic scaling benchmark across [0, 1, 3, 9] panels + 4 hidden panels.
    let bench = benchmark_idle_scaling(&[0, 1, 3, 9], 4, 60_000, 10_000);
    assert!(bench.hidden_panels_cost_zero);
    assert!(bench.all_within_memory_budget);
    assert_eq!(bench.samples.len(), 4);
    assert_eq!(bench.samples[0].total_wakeups, 0);
    assert_eq!(bench.samples[0].total_network_bytes, 0);
    // Coalescing keeps 9 panels at the exact same 6 wakeups/min as 1 panel (saving 48 wakeups!).
    assert_eq!(bench.samples[1].total_wakeups, 6);
    assert_eq!(bench.samples[3].total_wakeups, 6);
    assert_eq!(bench.samples[3].coalescing_saved_wakeups, 48);

    // 5. Fault isolation: broken + slow (5000 ms) panels isolate to Error without stalling input!
    let fault = verify_ambient_fault_isolation(&work);
    assert_eq!(fault.healthy_panel_status, AmbientHealthStatus::Healthy);
    assert_eq!(fault.broken_panel_status, AmbientHealthStatus::Error);
    assert_eq!(fault.slow_panel_status, AmbientHealthStatus::Error);
    assert_eq!(fault.fault_isolated_count, 2);
    assert!(!fault.desktop_input_stalled);
    assert_eq!(fault.desktop_inputs_processed, 2);
}

#[test]
fn clean_edition_zero_ai_parity_for_morph_and_ambient() {
    assert!(clean_edition_compatible());
    #[cfg(not(feature = "ai-ui"))]
    assert!(!ai_ui_compiled());
    #[cfg(feature = "ai-ui")]
    let _ = ai_ui_compiled();

    // Full offline workflow with zero AI dependency: Morph proposal + reset + Ambient NL preview.
    let contract = fixture_document_editor_contract();
    let mut session = MorphSession::new(contract, MorphPreset::Professional).unwrap();
    let prop = session
        .propose_from_text("child friendly", (1024, 600))
        .unwrap();
    assert!(prop.deterministic_offline && prop.preview_only);
    session.apply_proposal(&prop, (1024, 600)).unwrap();
    let reset = session
        .handle_reset_shortcut(MORPH_RESET_SHORTCUT, (1024, 600))
        .unwrap();
    assert_eq!(reset.restored_preset, MorphPreset::Professional);

    let space = SpaceId::new("clean_space").unwrap();
    let spec = AmbientPanelSpec {
        schema: AMBIENT_SCHEMA,
        panel_id: String::from("clean.health"),
        kind: AmbientPanelKind::ServiceHealth,
        title: String::from("Local Services"),
        a11y_label: String::from("Local service health panel"),
        layout: AmbientPanelLayout {
            col: 0,
            row: 0,
            width_cols: 4,
            height_rows: 2,
            compact: false,
        },
        source: AmbientSourceBinding {
            connector_id: String::from("connector.sys.health"),
            resource_scope: String::from("service:sys:health:read"),
            read_only: true,
            credentials_embedded: false,
            allowed_offline_snapshot: true,
            space_id: space.clone(),
        },
        refresh_interval_ms: 5_000,
        update_deadline_ms: 15_000,
        visible_spaces: vec![space.clone()],
        max_memory_bytes: 2_048,
        max_network_bytes_per_poll: 512,
    };
    let mut desktop = AmbientDesktop::new(space);
    desktop.add_panel(spec).unwrap();
    let tick = desktop.tick_batched(
        5_000,
        &[(
            "clean.health",
            AmbientPollObservation::Ok {
                summary: String::from("offline healthy"),
                payload_bytes: 64,
                elapsed_ms: 2,
            },
        )],
    );
    assert!(!tick.desktop_input_stalled);
    let view = desktop.render_view(6_000, &[]);
    assert_eq!(view.leaked_private_or_cred_count, 0);
    assert!(!view.stale_or_bad_shown_as_healthy);
    assert_eq!(view.panels[0].status, AmbientHealthStatus::Healthy);
}
