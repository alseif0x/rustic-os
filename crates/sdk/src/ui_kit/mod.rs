// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Shared Design System, Declarative Layout & Widget Engine, and RBus Scene
//! Builder Kit (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Preserves 100% backwards compatibility with all Aurora Forge v5 exports while adding curated
//! theme-pack terminal palettes, real Inter 4.1 / JetBrainsMonoNL text metrics, v6 `scene_bin`
//! binary fast-path commands, layout geometry, virtualized scrolling, universal text input
//! editing, and calm zero-neon v6 widgets.

pub mod input_field;
pub mod layout;
pub mod scene;
pub mod scroll;
pub mod text_metrics;
pub mod themes;
pub mod tokens;
pub mod trusted;
pub mod widgets;

pub use input_field::{TextFieldOutcome, TextFieldState};
pub use layout::{Clamp, EdgeInsets, Grid, HStack, SplitView, UiRect, VStack};
pub use scene::{
    BadgeTone, ButtonOpts, ButtonStyle, CMD_BORDER, CMD_CIRCLE, CMD_CIRCLE_STROKE, CMD_FILL_RECT,
    CMD_GRADIENT, CMD_ICON, CMD_IMAGE, CMD_LINE, CMD_POP_CLIP, CMD_PUSH_CLIP, CMD_ROUNDED_BORDER,
    CMD_ROUNDED_RECT, CMD_SHADOW, CMD_TEXT, CMD_TEXT_MONO, CMD_TEXT_PX, CMD_TEXT_SCALED,
    CMD_TEXT_V6, FAMILY_MONO, FAMILY_SANS, GRADIENT_DIAGONAL, GRADIENT_HORIZONTAL,
    GRADIENT_VERTICAL, MAX_SCENE_STR_BYTES, SHADOW_ACTIVE, SHADOW_CARD, SHADOW_FLOATING,
    SHADOW_WINDOW, SceneBuilder, TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT,
    TEXT_FLAG_ELLIPSIS, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y,
    encode_cmds_to_binary, set_scene_binary_request,
};
pub use scroll::{SCROLLBAR_MIN_THUMB, SCROLLBAR_THICKNESS, ScrollState};
pub use text_metrics::{
    MONO_ADVANCE_MILLI, char_advance_milli, char_index_at_x, char_index_at_x_family, ellipsize,
    ellipsize_family, mono_cell_px, prefix_width, text_width, text_width_family,
};
pub use themes::{
    ACTION_ROW_COMPACT_H, ACTION_ROW_H, BUTTON_H, CLAMP_MAX_W, CONTROLS_RESERVE_W, HEADER_BAR_H,
    INPUT_FIELD_H, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, RADIUS_XL, RADIUS_XS, SPACE_2XL,
    SPACE_LG, SPACE_MD, SPACE_SM, SPACE_XL, SPACE_XS, TYPE_BODY, TYPE_CAPTION, TYPE_DISPLAY,
    TYPE_HEADING, TYPE_MONO, TYPE_SMALL, TYPE_TITLE1, TYPE_TITLE2, TerminalPalette,
};
pub use tokens::{
    AccentKind, ShellThemeSnapshot, ThemePack, ThemePalette, WIN_FLAG_ALWAYS_ON_TOP,
    WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY,
    WIN_FLAG_UNIFIED_HEADER, app_badge_color, app_badge_tint, icon, open_window_request,
    parse_shell_config, query_shell_config_request, query_theme_request, set_shell_config_request,
};
pub use trusted::{
    InputOrigin, TrustedPromptSpec, UI_OP_TRUSTED_PROMPT_DISMISS, UI_OP_TRUSTED_PROMPT_POLL,
    UI_OP_TRUSTED_PROMPT_SHOW, parse_event_origin, trusted_prompt_dismiss_request,
    trusted_prompt_poll_request, trusted_prompt_show_request,
};
pub use widgets::{
    ActionRow, ComboRow, ContextMenu, ContextMenuItem, HeaderButton, ModalDialog, PreferencesGroup,
    SegmentOption, SegmentedControl, SliderRow, SplitHeaderBar, SwitchRow, Toast, draw_switch,
};
