// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` semantic-first UI engine, embedded Unicode bitmap font,
//! 2D software surface renderer, and multi-window compositor for RusticOS (`ADR-0006`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod agent_workspaces;
pub mod anim;
pub mod attention_ui;
pub mod blur;
pub mod color;
pub mod compositor;
pub mod draw;
pub mod font;
pub mod gamma;
pub mod glyph_atlas;
pub mod gradient;
pub mod hid_report;
pub mod icons;
pub mod input;
pub mod png_enc;
pub mod ps2;
pub mod sdk_parity;
pub mod semantic;
pub mod shadow;
pub mod surface;
pub mod ttf;
mod ttf_raster;
pub mod universal_clipboard;

pub use agent_workspaces::{
    AGENT_WORKSPACES_SCHEMA, ActiveSyntheticDrag, AgentDispatchOutcome, AgentSyntheticEvent,
    AgentWorkspaceError, AgentWorkspaceManager, ContentionBenchmarkReport, DispatchModeMetrics,
    EffectId, HumanInputEvent, HumanInputOutcome, InFlightEffect, InputDispatchMode,
    MAX_AGENT_WORKSPACES, MAX_IN_FLIGHT_EFFECTS, MAX_QUEUED_SYNTHETIC_EVENTS,
    MAX_SURFACE_BYTES_PER_WORKSPACE, MAX_WORKSPACE_AUDIT_LOG, MAX_WORKSPACE_CLIPBOARD_BYTES,
    OverviewControl, OverviewEntry, QueuedSyntheticEvent, ScopeGrantVerification,
    StopWorkspaceReport, SurfaceBinding, SurfaceId, SyntheticDrainReport, TakeoverReport,
    WorkspaceAuditEvent, WorkspaceId, WorkspaceLifecycleState, WorkspaceOwner,
    WorkspaceSecurityInvariants, detect_reserved_human_shortcut, measure_contention_and_dispatch,
};
pub use anim::{
    DEFAULT_SPRING_OMEGA_Q16, Q16_ONE, Spring1D, Tween, ease_in_out_cubic, ease_out_cubic,
    ease_out_quad, lerp_q16,
};
pub use attention_ui::{
    ATTENTION_UI_SCHEMA, AttentionUiError, DecisionInboxUi, FocusPanelUi, FocusProfileMode,
    LockScreenRedactedView, LockScreenSafetyNotice, LockScreenSafetyNoticeKind,
    MAX_ANNOUNCEMENT_LOG, MAX_DECISION_GROUPS, MAX_FOCUS_QUEUE, MAX_INBOX_CARDS,
    MAX_OPTIONS_PER_CARD, MAX_URGENT_ALERTS, UiAnnouncement, UiAnnouncementKind, UiBypassReason,
    UiCardState, UiDecisionCard, UiDecisionGroup, UiDecisionOption, UiDecisionRoute,
    UiDeliveryDisposition, UiGroupReviewStatus, UiHandoffSummary, UiInboxAction, UiNotice,
    UiNoticeKind, UiRiskLevel, redact_for_lock_screen,
};
pub use blur::{
    CachedBlurWallpaper, adaptive_blur_scale, box_blur_rgba_2pass, frosted_glass_panel,
};
pub use color::{Color, PixelFormat, blend_argb_over_opaque};
pub use compositor::damage_render::{
    CursorSaveUnder, blit_surface_clipped, damage_union, rect_intersects_damage,
};
pub use compositor::{
    AccentPreset, ActionEvent, CLIPBOARD_POPUP_WIDTH_DP, CONTROL_CENTER_WIDTH_DP,
    CSD_HEADER_HEIGHT_DP, ChromeButton, DESKTOP_CONTEXT_ITEMS, DOCK_HEIGHT_DP, DOCK_PINNED_APPS,
    Desktop, DesktopMenuItem, DesktopNotification, DesktopOutcome, DockMenuAction, DockPinnedApp,
    ExtendedSnapZone, FULL_TASKBAR_HEIGHT_DP, KEY_REPEAT_DELAY_MS, KEY_REPEAT_INTERVAL_MS,
    LAUNCHER_BUTTONS, LauncherButton, MAX_CLIPBOARD_BYTES, MAX_CLIPBOARD_HISTORY,
    MAX_INBOX_NOTIFICATIONS, MAX_NOTIFICATIONS, MAX_WINDOWS, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
    NOTIFICATION_TOAST_LIFETIME_MS, OSD_LIFETIME_MS, OsdKind, OverviewDragState, PowerProfile,
    PowerStatus, QUICK_DRAWER_WIDTH_DP, QuickDrawerTab, ResizeEdge, SNAP_HOVER_DWELL_MS,
    SYSTEM_TRAY_BUTTONS, ShellConfig, ShellLayoutMode, ShellOverlayKind, ShellOverlayState,
    ShellPalette, ShellTelemetry, SnapAssistState, TOP_BAR_HEIGHT_DP,
    TRUSTED_PROMPT_ARMING_DELAY_MS, TRUSTED_PROMPT_MAX_DETAIL_LINES, ThemeMode, TopBarMode,
    TrayButton, TrustedPromptButton, TrustedPromptDecision, TrustedPromptKind,
    TrustedPromptRequest, TrustedPromptState, UiError, WIN_FLAG_ALWAYS_ON_TOP, WIN_FLAG_CENTERED,
    WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WIN_FLAG_UNIFIED_HEADER,
    WORKSPACE_COUNT, Window, WindowChrome, WindowControlsSide, WindowCornerMode, WindowFlags,
    WindowMenuAction, WindowSnap, WindowSummary, csd_button_rects, csd_client_rect,
    csd_header_rect, csd_hit_button, dock_edge_reveal_band_px, dock_is_hidden, dock_rect, dp,
    is_unified_header, render_floating_dock, render_full_taskbar, render_top_bar, render_v5_window,
    render_v5_window_with_mode, top_bar_is_docked, top_bar_is_hidden, top_bar_rect, v5_client_rect,
    v5_window_radii, window_button_rects, window_header_rect, window_hit_button, work_area,
};
pub use draw::{
    blit_rounded, draw_line_aa, fill_circle, fill_hexagon, fill_rounded_rect,
    fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect,
    stroke_rounded_rect_corners,
};
pub use font::{
    BidiLayout, BidiRun, GLYPH_HEIGHT, GLYPH_WIDTH, GlyphLookup, TextDirection, TextStats,
    detect_text_direction, draw_bidi_text, draw_text, draw_text_aa, is_bidi_digit,
    is_ltr_strong_char, is_rtl_char, lookup_glyph, measure_text, mirror_bidi_delimiter,
    reorder_bidi_line, reorder_bidi_text, resolve_text_direction,
};
pub use glyph_atlas::{
    AtlasStats, DEFAULT_ATLAS_CAPACITY, DEFAULT_MONO_FONT_PX, DEFAULT_UI_FONT_PX, FontFamily,
    FontWeight, GlyphAtlas, TypographyEngine, scaled_px_size,
};
pub use gradient::{
    GradientDir, GradientStop, LinearGradient, RadialGradient, WallpaperPreset, blend_radial_glow,
    fill_linear_gradient, fill_radial_gradient, render_wallpaper,
};
pub use icons::{
    CursorShape, CursorSprite, DEFAULT_ICON_ATLAS_CAPACITY, IconAtlas, IconId, MAX_ICON_SIZE_PX,
    MIN_ICON_SIZE_PX, cursor_bounds, draw_cursor_aa, rasterize_icon,
};
pub use input::{
    ABS_MAX, ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, CURSOR_H, CURSOR_W, DeadKey, EV_ABS,
    EV_KEY, EV_REL, EV_SYN, InputEvent, InputOrigin, KEY_BRIGHTNESSDOWN, KEY_BRIGHTNESSUP,
    KEY_DELETE, KEY_END, KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6, KEY_F7, KEY_F8, KEY_F9,
    KEY_F10, KEY_F11, KEY_F12, KEY_HOME, KEY_LEFTMETA, KEY_MUTE, KEY_PAGEDOWN, KEY_PAGEUP,
    KEY_RIGHTMETA, KEY_SYSRQ, KEY_VOLUMEDOWN, KEY_VOLUMEUP, KeyKind, Keymap, Modifiers,
    MouseButton, PointerState, REL_HWHEEL, REL_WHEEL, REL_X, REL_Y, decode_evdev, draw_cursor,
    evdev_key_to_kind, translate_key, translate_key_seq,
};
pub use png_enc::{encode_rgb_png, encode_surface_png};
pub use ps2::{Ps2Decoder, Ps2MouseDecoder, Ps2MousePacket};
pub use rustic_simd_blit::active_simd_level;
pub use sdk_parity::{
    ActionClass, AppParityCoverage, ParityControlEntry, ParityCoverageReport,
    ParityValidationError, UiReceiptAttribution, is_protected_human_only_control,
    validate_parity_inventory,
};
pub use semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
pub use shadow::{ShadowCache, ShadowElevation, draw_drop_shadow};
pub use surface::{CaptureResult, DamageTracker, MAX_DAMAGE_RECTS, Rect, Surface};
pub use ttf::{RasterizedGlyph, TtfError, TtfFont, build_demo_sfnt_font, draw_ttf_text};
pub use universal_clipboard::{
    ClipboardAuditEvent, ClipboardEntry, ClipboardError, ClipboardRepresentation,
    ClipboardTransformPicker, CommittedPaste, CrossSpaceApproval, MAX_CLIPBOARD_HISTORY_ITEMS,
    MAX_CLIPBOARD_ITEM_BYTES, MAX_TABLE_COLS, MAX_TABLE_ROWS, PasteTarget, PeerGrant,
    PeerTransferOffer, PeerTransferReceipt, Sensitivity, SensitivityAssessment,
    SeparateTransformAuth, SpaceId, TableData, TableJsonFormat, TransformDestination,
    TransformHandlerDesc, TransformOption, TransformPreview, TypedRepresentation,
    UNIVERSAL_CLIPBOARD_SCHEMA, UniversalClipboard, classify_sensitivity, convert_representation,
    is_excluded_secret_text,
};

pub mod a11y_boot;
pub use a11y_boot::{
    A11Y_BOOT_SCHEMA, A11yBootError, A11ySurfaceKind, AssistiveActionRequest, AssistiveAdapterKind,
    AssistiveDispatchOutcome, AssistiveInputAdapter, AuditIssue, AuditIssueKind,
    BootToRescueAuditSummary, CONTROL_CENTER_FOCUS_IDS, ColorFilter,
    DEFAULT_LIGHT_SENSITIVE_LUMINANCE_CEILING_X1000, DisplayBoundaryEntry, DisplayControlBoundary,
    FocusAuditReport, FrameLuminanceGuard, FrameLuminanceSample, FrameTransitionStage,
    LIGHT_SENSITIVE_PROFILE_SCHEMA, LightSensitiveProfile, LocalScreenReader, LuminanceAuditReport,
    MASKED_INPUT_LABEL, MAX_CAPTION_LOG, MAX_DOCUMENT_DIMMING_PCT, MAX_LUMINANCE_SAMPLES,
    MAX_MAGNIFIER_PCT, MAX_SPOKEN_LOG, MAX_TEXT_SCALE_PCT, MEDICAL_GUARANTEE_CLAIMED,
    MIN_MAGNIFIER_PCT, MIN_TEXT_SCALE_PCT, OfflineCaptionLine, OverlayKeyAction,
    REDACTED_SECRET_LABEL, SpokenCue, SpokenPriority, apply_color_filter,
    audit_boot_to_rescue_surfaces, audit_surface_accessibility, build_trusted_prompt_semantic_tree,
    contains_secret_or_vault_marker, control_center_item_sr_meta, cycle_overlay_index,
    display_control_boundaries, is_error_semantic_node, is_private_semantic_node,
    mask_private_text, plan_overlay_key_step, quick_drawer_focus_ids_for_tab,
    quick_drawer_item_sr_meta, relative_luminance_x1000, sanitize_screen_reader_fields,
    wcag_contrast_ratio_x100,
};

pub mod experience_profiles;
pub use experience_profiles::{
    AuthorityInvarianceReport, BindingReviewItem, BindingReviewReason, ComplexityOverride,
    ComplexityPreset, DisclosureTier, EXPERIENCE_SCHEMA, EXPERIENCE_SCHEMA_VERSION,
    EffectiveAuthorityGrant, EssentialControlKind, ExperienceError, FamiliarLayout,
    FamiliarLayoutPreview, FamiliarLayoutSpec, FirstSessionFixtureReport, GRANT_ADMIN,
    GRANT_CREATE, GRANT_DELETE, GRANT_EXEC, GRANT_READ, GRANT_ROLLBACK, GRANT_SNAPSHOT,
    GRANT_WRITE, INSTANT_RESET_SHORTCUT, KeyboardLayout, KeyboardWorkflowResult,
    MAX_COMPLEXITY_OVERRIDES, MAX_CUSTOM_BINDINGS, NoviceVsExpertComparison, OnboardingKeyAction,
    OnboardingStep, OnboardingStepKind, OnboardingTutorial, PresetControlEntry, PresetSurfaceModel,
    ProtectedOperation, ProtectedOperationResult, ReachabilityReport, ReachabilitySurface,
    ResetFamiliarReport, SearchableSettingRoute, ShortcutBindingOutcome, ShortcutCatalogEntry,
    ShortcutConflictKind, ShortcutTranslation, UpgradeDefaultChange, UpgradeMergeReport,
    UserExperienceState, UserShortcutBinding, UserUnrelatedPreferences, apply_complexity_preset,
    apply_familiar_layout, assign_custom_binding, build_surface_model, canonicalize_shortcut,
    compare_novice_and_expert_tasks, complete_files_task_keyboard, complete_recovery_flow_keyboard,
    detect_shortcut_conflict, evaluate_protected_operation, instant_reset_experience,
    merge_preferences_on_upgrade, preset_grants_privilege, preview_familiar_layout,
    reset_complexity_preset, reset_familiar_defaults, resolve_canonical_action,
    revert_last_familiar_layout, run_first_session_fixture, screen_reader_shortcut_label,
    search_settings_route, set_per_user_override, shortcut_catalog, suggest_safe_alternatives,
    translate_shortcut_or_query, verify_guaranteed_reachability,
    verify_preset_authority_invariance,
};

pub mod composable_desktop;
pub use composable_desktop::{
    AMBIENT_SCHEMA, AmbientActionHandoff, AmbientBatchTickReport, AmbientDesktop,
    AmbientDesktopView, AmbientFaultIsolationReport, AmbientHealthStatus,
    AmbientInputDispatchResult, AmbientPanelKind, AmbientPanelLayout, AmbientPanelPreview,
    AmbientPanelRuntime, AmbientPanelSpec, AmbientPollObservation, AmbientRenderedPanel,
    AmbientScalingBenchmarkReport, AmbientScalingSample, AmbientSourceBinding, AmbientVisualEdit,
    ComposableError, DEFAULT_AMBIENT_BATCH_CADENCE_MS, FixtureDocumentState, MAX_AMBIENT_PANELS,
    MAX_MORPH_CONTROLS, MAX_MORPH_OVERRIDES, MAX_PANEL_MEMORY_BYTES, MAX_PANEL_NETWORK_BYTES,
    MAX_PANEL_POLL_BUDGET_MS, MAX_TOTAL_AMBIENT_MEMORY_BYTES, MIN_PANEL_REFRESH_INTERVAL_MS,
    MORPH_RESET_SHORTCUT, MORPH_SCHEMA, MorphConditionComparison, MorphConditionMetrics,
    MorphControlOverride, MorphControlProtection, MorphControlSpec, MorphCustomizationMask,
    MorphDisplayCondition, MorphEffectiveLayout, MorphEquivalenceReport, MorphLayoutContract,
    MorphLayoutProposal, MorphPreset, MorphPreview, MorphRecoveryKind, MorphRecoveryReport,
    MorphRenderedControl, MorphResetReport, MorphSession, MorphUpgradeReport, MorphUserProfile,
    MorphVisualEdit, OfflineSnapshot, PinnedActionKind, REDACTED_LOCKED_TEXT, REDACTED_SPACE_TEXT,
    SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL, ai_ui_compiled, benchmark_idle_scaling,
    clean_edition_compatible, compare_rendering_conditions, decode_morph_profile,
    encode_morph_profile, fixture_ambient_panels, fixture_document_editor_contract,
    fixture_finance_ledger_contract, propose_ambient_panel_from_text, recover_morph_profile,
    verify_ambient_fault_isolation, verify_preset_equivalence,
    verify_simplified_not_access_control,
};

pub mod translation;
pub use translation::{
    AccessibilityTranslationOverlay, AudioCaptionChunk, AudioSourceKind, AudioSourceSelection,
    CaptionError, CoverageBreakdownReport, DomainFixtureSample, ExternalDisclosureReview,
    LIVE_CAPTIONS_SCHEMA, LanguageCode, LiveCaptionEntry, LiveCaptionMetrics, LiveCaptionSession,
    MAX_CAPTION_RING_ENTRIES, NATIVE_TRANSLATION_SCHEMA, NativeTranslationEngine,
    OverlayActionDispatch, OverlayBuildOptions, OverlayControlSpec, OverlayTranslationReport,
    ProtectedToken, ProtectedTokenKind, SelectedTextRequest, SelectedTextTranslation,
    SurfaceCoverageEntry, SurfaceSecurityTag, TerminologyOverride, TranslatedNodeEntry,
    TranslationError, TranslationExclusionReason, TranslationProvider, TranslationSurfaceKind,
    UncertaintyIndicator, build_coverage_breakdown_report, check_surface_security,
    extract_protected_tokens, fixture_domain_samples, fixture_multilingual_form,
    fixture_swedish_spanish_captions, fixture_trusted_prompt_form, translate_selected_text,
};
