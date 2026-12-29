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
    AccentPreset, ActionEvent, CLIPBOARD_POPUP_WIDTH_DP, CONTROL_CENTER_WIDTH_DP, ChromeButton,
    DESKTOP_CONTEXT_ITEMS, DOCK_HEIGHT_DP, DOCK_PINNED_APPS, Desktop, DesktopMenuItem,
    DesktopNotification, DesktopOutcome, DockPinnedApp, ExtendedSnapZone, FULL_TASKBAR_HEIGHT_DP,
    LAUNCHER_BUTTONS, LauncherButton, MAX_CLIPBOARD_BYTES, MAX_CLIPBOARD_HISTORY,
    MAX_INBOX_NOTIFICATIONS, MAX_NOTIFICATIONS, MAX_WINDOWS, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
    OverviewDragState, PowerProfile, PowerStatus, QUICK_DRAWER_WIDTH_DP, QuickDrawerTab,
    ResizeEdge, SYSTEM_TRAY_BUTTONS, ShellConfig, ShellLayoutMode, ShellOverlayKind,
    ShellOverlayState, ShellPalette, ShellTelemetry, SnapAssistState, TOP_BAR_HEIGHT_DP,
    TRUSTED_PROMPT_ARMING_DELAY_MS, TRUSTED_PROMPT_MAX_DETAIL_LINES, ThemeMode, TopBarMode,
    TrayButton, TrustedPromptButton, TrustedPromptDecision, TrustedPromptKind,
    TrustedPromptRequest, TrustedPromptState, UiError, WIN_FLAG_ALWAYS_ON_TOP, WIN_FLAG_CENTERED,
    WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WORKSPACE_COUNT, Window,
    WindowChrome, WindowControlsSide, WindowCornerMode, WindowFlags, WindowSnap, WindowSummary,
    dock_is_hidden, dock_rect, dp, render_floating_dock, render_full_taskbar, render_top_bar,
    render_v5_window, render_v5_window_with_mode, top_bar_is_docked, top_bar_is_hidden,
    top_bar_rect, v5_client_rect, v5_window_radii, work_area,
};
pub use draw::{
    blit_rounded, draw_line_aa, fill_circle, fill_hexagon, fill_rounded_rect,
    fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect,
    stroke_rounded_rect_corners,
};
pub use font::{
    GLYPH_HEIGHT, GLYPH_WIDTH, GlyphLookup, TextStats, draw_text, draw_text_aa, lookup_glyph,
    measure_text,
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
    CursorShape, DEFAULT_ICON_ATLAS_CAPACITY, IconAtlas, IconId, MAX_ICON_SIZE_PX,
    MIN_ICON_SIZE_PX, cursor_bounds, draw_cursor_aa, rasterize_icon,
};
pub use input::{
    ABS_MAX, ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, CURSOR_H, CURSOR_W, DeadKey, EV_ABS,
    EV_KEY, EV_REL, EV_SYN, InputEvent, InputOrigin, KEY_DELETE, KEY_END, KEY_HOME, KEY_LEFTMETA,
    KEY_PAGEDOWN, KEY_PAGEUP, KEY_RIGHTMETA, KEY_SYSRQ, KeyKind, Keymap, Modifiers, MouseButton,
    PointerState, REL_WHEEL, REL_X, REL_Y, decode_evdev, draw_cursor, evdev_key_to_kind,
    translate_key,
};
pub use png_enc::{encode_rgb_png, encode_surface_png};
pub use ps2::{Ps2Decoder, Ps2MouseDecoder, Ps2MousePacket};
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
