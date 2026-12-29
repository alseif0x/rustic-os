// SPDX-License-Identifier: Apache-2.0
//! Integration tests for RusticOS Wave 5 / M137 (`#271`):
//! BiDi/RTL shaping, Arabic/Hebrew bitmap glyph rendering, opt-in selected-text and
//! accessibility-tree translation overlays, terminology overrides, uncertainty cues,
//! protected-surface exclusions, offline-first provider honesty, and authorized live captions.
//!
//! Runs identically under default features AND Clean Edition (`--no-default-features`, 0% AI).

use rustic_ui::{
    AccessibilityTranslationOverlay, AudioCaptionChunk, AudioSourceKind, AudioSourceSelection,
    CaptionError, Color, ExternalDisclosureReview, GLYPH_WIDTH, LIVE_CAPTIONS_SCHEMA, LanguageCode,
    LiveCaptionSession, NATIVE_TRANSLATION_SCHEMA, NativeTranslationEngine, OverlayBuildOptions,
    SelectedTextRequest, Surface, SurfaceSecurityTag, TerminologyOverride, TextDirection,
    TranslationError, TranslationExclusionReason, TranslationProvider, TranslationSurfaceKind,
    UncertaintyIndicator, build_coverage_breakdown_report, detect_text_direction, draw_bidi_text,
    draw_text, fixture_domain_samples, fixture_multilingual_form, fixture_swedish_spanish_captions,
    fixture_trusted_prompt_form, reorder_bidi_line, translate_selected_text,
};

#[test]
fn acceptance_1_form_expansion_rtl_bidi_dynamic_labels_and_zero_glyph_replacements() {
    let mut engine = NativeTranslationEngine::new();
    let (tree, controls) = fixture_multilingual_form();
    let orig_focus = tree.focusable_ids();
    assert!(orig_focus.len() >= 5);

    // 1A. Expansion target language (English -> German): verify expansion ratio > 130%,
    // zero clipping, identical action_ids, focus order, keyboard shortcuts, and side-by-side originals.
    let mut de_overlay = AccessibilityTranslationOverlay::build(
        &mut engine,
        &tree,
        &controls,
        &OverlayBuildOptions::new(
            LanguageCode::En,
            LanguageCode::De,
            TranslationSurfaceKind::NativeAccessibility,
        ),
    )
    .expect("build German expansion overlay");

    let de_report = de_overlay.report();
    assert_eq!(de_report.schema, NATIVE_TRANSLATION_SCHEMA);
    assert_eq!(de_report.overlay_focus_order, orig_focus);
    assert_eq!(de_report.clipped_controls, 0);
    assert_eq!(de_report.translated_protected_nodes, 0);
    assert_eq!(de_report.external_requests, 0);
    assert!(!de_report.auto_submitted);
    assert!(
        de_report.max_expansion_ratio_pct >= 200,
        "expected German UI expansion >= 200%, got {}%",
        de_report.max_expansion_ratio_pct
    );

    // Verify action identity & shortcuts stay identical before/after translation.
    assert_eq!(
        de_overlay.resolve_shortcut("Ctrl+S"),
        Some((12, "action.save"))
    );
    assert_eq!(
        de_overlay.resolve_shortcut("Ctrl+,"),
        Some((13, "action.open_settings"))
    );
    assert_eq!(
        de_overlay.resolve_shortcut("Alt+R"),
        Some((14, "action.refresh"))
    );
    assert_eq!(
        de_overlay.resolve_shortcut("Ctrl+Enter"),
        Some((15, "action.submit"))
    );
    assert_eq!(
        de_overlay.resolve_shortcut("Esc"),
        Some((16, "action.cancel"))
    );

    let save_dispatch = de_overlay.activate_node(12).expect("activate save");
    assert_eq!(save_dispatch.action_id, "action.save");
    assert_eq!(save_dispatch.original_label, "Save");
    assert_eq!(
        save_dispatch.translated_label.as_deref(),
        Some("Änderungen dauerhaft speichern")
    );
    assert!(!save_dispatch.auto_submitted);

    // Verify dynamic label translation preserves numbers & placeholders and updates cleanly.
    let status_before = de_overlay.entry(11).expect("status entry");
    assert_eq!(status_before.original_label, "Status: 3 items {sync_id}");
    assert!(
        status_before
            .translated_label
            .as_deref()
            .unwrap()
            .contains("3")
            && status_before
                .translated_label
                .as_deref()
                .unwrap()
                .contains("{sync_id}")
    );
    assert!(status_before.side_by_side_original_accessible);

    let updated = de_overlay
        .update_dynamic_label(&mut engine, 11, "Status: 7 items {sync_id}")
        .expect("dynamic status update");
    assert_eq!(updated.action_id, "status.sync_count");
    assert_eq!(updated.original_label, "Status: 7 items {sync_id}");
    let updated_tr = updated.translated_label.as_deref().unwrap();
    assert!(updated_tr.contains("7") && updated_tr.contains("{sync_id}"));
    assert_eq!(de_overlay.overlay_focus_order(), orig_focus);

    // 1B. RTL targets (Arabic + Hebrew): verify BiDi visual reordering, embedded LTR token
    // preservation, paired delimiter mirroring, logical<->visual hit-testing, and 0 glyph replacements.
    for lang in [LanguageCode::Ar, LanguageCode::He] {
        let rtl_overlay = AccessibilityTranslationOverlay::build(
            &mut engine,
            &tree,
            &controls,
            &OverlayBuildOptions::new(
                LanguageCode::En,
                lang,
                TranslationSurfaceKind::NativeAccessibility,
            ),
        )
        .expect("build RTL overlay");
        let rep = rtl_overlay.report();
        assert_eq!(rep.overlay_focus_order, orig_focus);
        assert_eq!(rep.clipped_controls, 0);
        assert_eq!(rep.translated_protected_nodes, 0);
        assert_eq!(
            rtl_overlay.resolve_shortcut("Ctrl+S"),
            Some((12, "action.save"))
        );
        assert_eq!(
            rtl_overlay
                .activate_node(15)
                .expect("activate submit")
                .action_id,
            "action.submit"
        );

        let status = rtl_overlay.entry(11).expect("rtl status");
        assert_eq!(status.direction, TextDirection::Rtl);
        assert!(status.side_by_side_original_accessible);
        let tr = status.translated_label.as_deref().unwrap();
        let vis = status.visual_label.as_deref().unwrap();
        assert!(tr.contains('3') && tr.contains("{sync_id}"), "tr={tr}");
        assert!(
            vis.contains('3') && vis.contains("{sync_id}"),
            "embedded LTR tokens must remain LTR inside RTL visual order: vis={vis}"
        );
        let layout = status.bidi_layout.as_ref().expect("bidi layout");
        assert_eq!(layout.base_direction, TextDirection::Rtl);
        assert_eq!(layout.logical_to_visual.len(), layout.logical_len);
        assert_eq!(layout.visual_to_logical.len(), layout.logical_len);
        for l in 0..layout.logical_len {
            let v = layout.visual_index_for_logical(l).unwrap();
            assert_eq!(layout.logical_index_for_visual(v), Some(l));
            let px = layout.cursor_x_for_logical(l, 10, GLYPH_WIDTH);
            assert_eq!(layout.hit_test_x(px + 2, 10, GLYPH_WIDTH), Some(l));
        }

        // Render RTL overlay onto a software surface and confirm zero replaced glyphs.
        let mut surface = Surface::new(820, 480, Color::BLACK);
        let stats = rtl_overlay.render_overlay_preview(&mut surface);
        assert!(stats.codepoints > 20);
        assert_eq!(
            stats.replaced_count, 0,
            "expected zero replaced bitmap glyphs for {:?}",
            lang
        );
    }

    // 1C. Direct BiDi line engine tests: direction detection, paired delimiter mirroring,
    // inline code, URLs, printf placeholders, and error IDs inside Arabic & Hebrew lines.
    let ar_line = "مرحبا (عالم) ERR_404 تشغيل `cargo test` https://rusticos.example/v2 %s {count}";
    assert_eq!(detect_text_direction(ar_line), TextDirection::Rtl);
    let ar_layout = reorder_bidi_line(ar_line, TextDirection::Auto);
    assert_eq!(ar_layout.base_direction, TextDirection::Rtl);
    assert_eq!(ar_layout.mirrored_delimiters, 2);
    for token in [
        "ERR_404",
        "`cargo test`",
        "https://rusticos.example/v2",
        "%s",
        "{count}",
    ] {
        assert!(
            ar_layout.visual.contains(token),
            "expected LTR token {token:?} verbatim in visual {:?}",
            ar_layout.visual
        );
    }

    let he_line = "שלום [1] <בדיקה> (ORD-9042) {user}";
    assert_eq!(detect_text_direction(he_line), TextDirection::Rtl);
    let he_layout = reorder_bidi_line(he_line, TextDirection::Auto);
    assert_eq!(he_layout.mirrored_delimiters, 6);
    assert!(he_layout.visual.contains("ORD-9042"));
    assert!(he_layout.visual.contains("{user}"));
    assert!(he_layout.visual.contains("[1]"));

    let mut surf = Surface::new(640, 64, Color::BLACK);
    let (bidi_stats, _) = draw_bidi_text(
        &mut surf,
        4,
        4,
        Color::WHITE,
        ar_line,
        TextDirection::Auto,
        None,
    );
    assert_eq!(bidi_stats.replaced_count, 0);
    let he_stats = draw_text(&mut surf, 4, 24, Color::WHITE, &he_layout.visual, None);
    assert_eq!(he_stats.replaced_count, 0);
}

#[test]
fn acceptance_2_domain_fixtures_token_preservation_terminology_overrides_and_uncertainty() {
    let mut engine = NativeTranslationEngine::new();
    engine.add_terminology_override(TerminologyOverride {
        source_lang: LanguageCode::En,
        target_lang: LanguageCode::Es,
        source_term: String::from("snapshot"),
        target_term: String::from("punto-CoW"),
        case_sensitive: false,
    });

    let samples = fixture_domain_samples();
    assert_eq!(samples.len(), 5);

    for sample in &samples {
        let req = SelectedTextRequest::new(
            sample.text,
            sample.source_lang,
            LanguageCode::Es,
            sample.surface,
        );
        let res = translate_selected_text(&mut engine, &req).expect("translate fixture sample");
        assert_eq!(res.provider, TranslationProvider::LocalOfflinePack);
        assert_eq!(res.external_requests, 0);
        assert!(!res.silent_cloud_fallback);
        assert!(!res.auto_submitted);
        assert_eq!(res.original_text, sample.text);

        for tok in &sample.expected_preserved_tokens {
            assert!(
                res.translated_text.contains(tok),
                "fixture {} lost token {:?} in {:?}",
                sample.id,
                tok,
                res.translated_text
            );
        }
        if sample.id == "doc-snapshot-excerpt" {
            assert!(
                res.translated_text.contains("punto-CoW"),
                "expected terminology override in {:?}",
                res.translated_text
            );
            assert!(!res.applied_overrides.is_empty());
        }
        if sample.expect_uncertain {
            assert!(
                res.uncertainty.is_uncertain(),
                "expected uncertainty cue for {} got {:?}",
                sample.id,
                res.uncertainty
            );
        } else {
            assert_eq!(
                res.uncertainty,
                UncertaintyIndicator::Reviewed,
                "expected Reviewed confidence for {} got {:?}",
                sample.id,
                res.uncertainty
            );
        }
    }

    // Verify UntranslatedFallback when prose consists purely of unknown technical neologisms.
    let unknown_req = SelectedTextRequest::new(
        "Zorblaxian hyperquantizer ERR_404",
        LanguageCode::En,
        LanguageCode::Es,
        TranslationSurfaceKind::DocumentExcerpt,
    );
    let unknown_res = engine
        .translate_selected_text(&unknown_req)
        .expect("fallback translation");
    assert_eq!(
        unknown_res.uncertainty,
        UncertaintyIndicator::UntranslatedFallback
    );
    assert!(unknown_res.translated_text.contains("ERR_404"));

    // Verify CoverageBreakdownReport reports all 7 surfaces separately (never conflated).
    let report = build_coverage_breakdown_report(&mut engine, LanguageCode::Ar);
    assert_eq!(report.by_surface.len(), TranslationSurfaceKind::ALL.len());
    assert_eq!(report.translated_protected_nodes, 0);
    assert_eq!(report.external_requests, 0);
    assert!(report.total_protected_excluded >= 5);
    for expected_kind in TranslationSurfaceKind::ALL {
        let row = report
            .by_surface
            .iter()
            .find(|r| r.surface == expected_kind)
            .expect("surface row present");
        assert!(
            row.fixture_count > 0 && row.translated_count > 0,
            "expected non-zero coverage for {:?}",
            expected_kind
        );
    }
}

#[test]
fn acceptance_3_hard_security_exclusions_passwords_trusted_prompts_vault_and_no_auto_submit() {
    let mut engine = NativeTranslationEngine::new();

    // 3A. Password and protected vault nodes inside a regular form are strictly excluded.
    let (form_tree, form_controls) = fixture_multilingual_form();
    let mut overlay = AccessibilityTranslationOverlay::build(
        &mut engine,
        &form_tree,
        &form_controls,
        &OverlayBuildOptions::new(
            LanguageCode::En,
            LanguageCode::Es,
            TranslationSurfaceKind::NativeAccessibility,
        ),
    )
    .expect("build form overlay");

    let rep = overlay.report();
    assert_eq!(rep.translated_protected_nodes, 0);
    assert!(!rep.auto_submitted);
    assert_eq!(rep.excluded_node_count, 2);

    let pwd = overlay.entry(17).expect("password entry");
    assert!(pwd.excluded);
    assert_eq!(
        pwd.exclusion_reason,
        Some(TranslationExclusionReason::PasswordField)
    );
    assert!(pwd.translated_label.is_none());

    let vault = overlay.entry(18).expect("vault entry");
    assert!(vault.excluded);
    assert_eq!(
        vault.exclusion_reason,
        Some(TranslationExclusionReason::ProtectedOrVaultSurface)
    );
    assert!(vault.translated_label.is_none());

    // Dynamic update attempting to translate a password node or inject a secret fails closed.
    assert!(matches!(
        overlay.update_dynamic_label(&mut engine, 17, "New Password"),
        Err(TranslationError::ProtectedSurface {
            reason: TranslationExclusionReason::PasswordField,
            ..
        })
    ));
    assert!(matches!(
        overlay.update_dynamic_label(&mut engine, 11, "Token sk-live-9876543210"),
        Err(TranslationError::ProtectedSurface {
            reason: TranslationExclusionReason::SecretMarkerDetected,
            ..
        })
    ));

    // 3B. ADR-0007 Trusted System Prompt surface is auto-detected AND excluded unconditionally.
    let trusted_tree = fixture_trusted_prompt_form();
    let trusted_overlay = AccessibilityTranslationOverlay::build(
        &mut engine,
        &trusted_tree,
        &[],
        &OverlayBuildOptions::new(
            LanguageCode::En,
            LanguageCode::Es,
            TranslationSurfaceKind::NativeAccessibility,
        ),
    )
    .expect("trusted prompt overlay safely excludes all nodes");
    let trusted_rep = trusted_overlay.report();
    assert_eq!(trusted_rep.translated_node_count, 0);
    assert_eq!(trusted_rep.translated_protected_nodes, 0);
    assert_eq!(trusted_rep.excluded_node_count, trusted_tree.nodes.len());
    assert!(!trusted_rep.auto_submitted);
    assert!(trusted_overlay.entries().iter().all(|e| {
        e.excluded
            && e.translated_label.is_none()
            && e.exclusion_reason == Some(TranslationExclusionReason::TrustedSystemPrompt)
    }));

    // 3C. Selected-text requests targeting password, trusted prompt, vault, or secret markers fail closed.
    for (text, tag, expected_reason) in [
        (
            "hunter2",
            SurfaceSecurityTag::PasswordInput,
            TranslationExclusionReason::PasswordField,
        ),
        (
            "Approve grant for /work",
            SurfaceSecurityTag::TrustedSystemPrompt,
            TranslationExclusionReason::TrustedSystemPrompt,
        ),
        (
            "Private vault note",
            SurfaceSecurityTag::ProtectedVault,
            TranslationExclusionReason::ProtectedOrVaultSurface,
        ),
        (
            "Authorization: Bearer tok_secret_123",
            SurfaceSecurityTag::Normal,
            TranslationExclusionReason::SecretMarkerDetected,
        ),
        (
            "Read /vault/keys/id_ed25519",
            SurfaceSecurityTag::Normal,
            TranslationExclusionReason::SecretMarkerDetected,
        ),
    ] {
        let mut req = SelectedTextRequest::new(
            text,
            LanguageCode::En,
            LanguageCode::Es,
            TranslationSurfaceKind::DocumentExcerpt,
        );
        req.security_tag = tag;
        let err = engine
            .translate_selected_text(&req)
            .expect_err("protected text must be refused");
        assert!(
            matches!(err, TranslationError::ProtectedSurface { reason, .. } if reason == expected_reason),
            "unexpected error for {text:?}: {err:?}"
        );
    }

    // 3D. Auto-reply and auto-submit are unconditionally forbidden.
    assert!(matches!(
        engine.attempt_auto_reply_or_submit("submit_form"),
        Err(TranslationError::AutoActionForbidden(_))
    ));
    assert_eq!(engine.external_requests(), 0);
}

#[test]
fn acceptance_4_offline_pack_removal_zero_cloud_fallback_and_explicit_external_disclosure() {
    let mut engine = NativeTranslationEngine::new();
    engine.set_networking_enabled(false);
    assert!(engine.remove_pack(LanguageCode::Fr));
    assert!(!engine.has_pack(LanguageCode::Fr));

    // 4A. Offline + removed pack -> explicit PackUnavailableOffline, zero silent cloud fallback.
    let req = SelectedTextRequest::new(
        "Save workspace snapshot",
        LanguageCode::En,
        LanguageCode::Fr,
        TranslationSurfaceKind::DocumentExcerpt,
    );
    let err = engine
        .translate_selected_text(&req)
        .expect_err("offline missing pack must refuse");
    match err {
        TranslationError::PackUnavailableOffline {
            source_lang,
            target_lang,
            pack_lang,
            silent_cloud_fallback,
            external_requests,
            explanation,
        } => {
            assert_eq!(source_lang, LanguageCode::En);
            assert_eq!(target_lang, LanguageCode::Fr);
            assert_eq!(pack_lang, LanguageCode::Fr);
            assert!(!silent_cloud_fallback);
            assert_eq!(external_requests, 0);
            assert!(explanation.contains("fr") && explanation.contains("disabled"));
        }
        other => panic!("expected PackUnavailableOffline, got {other:?}"),
    }
    assert_eq!(engine.external_requests(), 0);

    // 4B. Enable networking without explicit ExternalDisclosureReview -> MUST NOT auto-send.
    engine.set_networking_enabled(true);
    let no_disc = engine
        .translate_selected_text(&req)
        .expect_err("must require explicit external disclosure");
    assert!(matches!(
        no_disc,
        TranslationError::ExternalDisclosureRequired {
            target_lang: LanguageCode::Fr,
            external_requests: 0,
            ..
        }
    ));
    assert_eq!(engine.external_requests(), 0);

    // Unconfirmed or mismatched-surface disclosure is also rejected.
    let mut bad_req = req.clone();
    bad_req.external_disclosure = Some(ExternalDisclosureReview {
        approved: true,
        provider_name: String::from("external-nmt"),
        destination_region: String::from("eu-north-1"),
        reviewed_surface: TranslationSurfaceKind::Email, // mismatch!
        user_confirmed_data_leaves_device: true,
    });
    assert!(matches!(
        engine.translate_selected_text(&bad_req),
        Err(TranslationError::ExternalDisclosureRequired {
            external_requests: 0,
            ..
        })
    ));
    assert_eq!(engine.external_requests(), 0);

    // 4C. Even with valid online disclosure, protected surfaces are NEVER forwarded externally.
    let valid_disclosure = ExternalDisclosureReview {
        approved: true,
        provider_name: String::from("external-nmt"),
        destination_region: String::from("eu-north-1"),
        reviewed_surface: TranslationSurfaceKind::DocumentExcerpt,
        user_confirmed_data_leaves_device: true,
    };
    let mut secret_req = SelectedTextRequest::new(
        "password=topsecret",
        LanguageCode::En,
        LanguageCode::Fr,
        TranslationSurfaceKind::DocumentExcerpt,
    );
    secret_req.external_disclosure = Some(valid_disclosure.clone());
    assert!(matches!(
        engine.translate_selected_text(&secret_req),
        Err(TranslationError::ProtectedSurface { .. })
    ));
    assert_eq!(engine.external_requests(), 0);

    // 4D. Valid disclosure for normal text allows disclosed external translation cleanly.
    let mut disclosed_req = req;
    disclosed_req.external_disclosure = Some(valid_disclosure);
    let ok = engine
        .translate_selected_text(&disclosed_req)
        .expect("explicitly disclosed external translation succeeds");
    assert_eq!(ok.provider, TranslationProvider::ExternalDisclosed);
    assert_eq!(ok.external_requests, 1);
    assert!(!ok.silent_cloud_fallback);
    assert_eq!(engine.external_requests(), 1);
}

#[test]
fn acceptance_5_authorized_swedish_spanish_live_captions_metrics_and_immediate_stop() {
    let mut engine = NativeTranslationEngine::new();
    engine.set_networking_enabled(false);

    // 5A. Refuse unauthorized source, empty source, and hidden capture indicator.
    let unauth_src = AudioSourceSelection {
        source_id: String::from("call.01"),
        label: String::from("Call"),
        kind: AudioSourceKind::MeetingCall,
        user_authorized: false,
    };
    assert_eq!(
        LiveCaptionSession::start(
            unauth_src,
            LanguageCode::Sv,
            LanguageCode::Es,
            true,
            &engine
        )
        .unwrap_err(),
        CaptionError::SourceNotAuthorized
    );

    let auth_src = AudioSourceSelection::authorized(
        "meeting.sv_es.01",
        "Stockholm-Madrid Sync",
        AudioSourceKind::MeetingCall,
    );
    assert_eq!(
        LiveCaptionSession::start(
            auth_src.clone(),
            LanguageCode::Sv,
            LanguageCode::Es,
            false,
            &engine
        )
        .unwrap_err(),
        CaptionError::CaptureIndicatorRequired
    );

    // 5B. Start authorized Swedish -> Spanish live caption session offline.
    let mut session =
        LiveCaptionSession::start(auth_src, LanguageCode::Sv, LanguageCode::Es, true, &engine)
            .expect("start authorized live caption session");
    assert!(session.is_capture_active());
    assert!(session.is_capture_indicator_visible());
    assert!(!session.is_recording_enabled());

    for chunk in fixture_swedish_spanish_captions() {
        let entry = session
            .push_chunk(chunk, &mut engine)
            .expect("process authorized sv->es chunk");
        assert!(!entry.translated_text.is_empty());
        assert!(entry.caption_delay_ms > 0);
    }

    // Secret-bearing audio segment is refused without corrupting session state.
    let secret_chunk = AudioCaptionChunk {
        seq: 99,
        timestamp_ms: 12_000,
        transcript: String::from("Min nyckel är sk-secret-token-999"),
        reference_translation: None,
        decode_latency_ms: 20,
        translate_latency_ms: 10,
    };
    assert_eq!(
        session.push_chunk(secret_chunk, &mut engine).unwrap_err(),
        CaptionError::ProtectedAudioSegmentRefused
    );

    // Verify measured delay, reviewed-sample error rate, memory usage, and zero default recording.
    let active_metrics = session.metrics();
    assert_eq!(active_metrics.schema, LIVE_CAPTIONS_SCHEMA);
    assert!(active_metrics.capture_active);
    assert!(active_metrics.capture_indicator_visible);
    assert!(!active_metrics.recording_enabled);
    assert_eq!(active_metrics.recorded_audio_bytes, 0);
    assert_eq!(active_metrics.chunks_processed, 4);
    assert_eq!(active_metrics.reviewed_samples, 4);
    assert!(active_metrics.caption_delay_ms >= 50 && active_metrics.caption_delay_ms <= 100);
    assert!(
        active_metrics.translation_error_rate_pct <= 25,
        "unexpectedly high WER: {}%",
        active_metrics.translation_error_rate_pct
    );
    assert!(active_metrics.memory_bytes > 16 * 1024);
    assert_eq!(active_metrics.external_requests, 0);
    assert!(!active_metrics.silent_cloud_fallback);

    // Verify preserved tokens in translated Swedish -> Spanish captions.
    assert!(session.entries()[1].translated_text.contains("ORD-9042"));
    assert!(session.entries()[1].translated_text.contains("1,250.50"));
    assert!(session.entries()[2].translated_text.contains("{user}"));
    assert!(session.entries()[2].translated_text.contains("14:00"));

    // 5C. Stop immediately releases capture & scratch memory and rejects any subsequent dispatch.
    let mem_before_stop = active_metrics.memory_bytes;
    session.stop();
    assert!(!session.is_capture_active());
    assert!(!session.is_capture_indicator_visible());
    let stopped_metrics = session.metrics();
    assert!(!stopped_metrics.capture_active);
    assert!(!stopped_metrics.capture_indicator_visible);
    assert!(stopped_metrics.memory_bytes < mem_before_stop);

    let after_stop = AudioCaptionChunk {
        seq: 5,
        timestamp_ms: 15_000,
        transcript: String::from("Tack, mötet avslutas nu."),
        reference_translation: None,
        decode_latency_ms: 30,
        translate_latency_ms: 10,
    };
    assert_eq!(
        session.push_chunk(after_stop, &mut engine).unwrap_err(),
        CaptionError::CaptureStopped
    );
    assert_eq!(session.metrics().chunks_processed, 4);
}
