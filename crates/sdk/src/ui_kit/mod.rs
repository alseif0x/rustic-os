// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Shared Design System & RBus Scene Builder Kit (`M93`).
//!
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` design tokens, live theme/accent sync helpers,
//! and reusable v5 rounded/vector-icon/typography widgets shared across all 15 RusticOS GUI apps.

pub mod scene;
pub mod text_metrics;
pub mod tokens;
pub mod trusted;

pub use scene::{
    BadgeTone, ButtonOpts, ButtonStyle, FAMILY_MONO, FAMILY_SANS, GRADIENT_DIAGONAL,
    GRADIENT_HORIZONTAL, GRADIENT_VERTICAL, SHADOW_ACTIVE, SHADOW_CARD, SHADOW_FLOATING,
    SHADOW_WINDOW, SceneBuilder, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y,
};
pub use text_metrics::text_width;
pub use tokens::{
    AccentKind, ShellThemeSnapshot, ThemePack, ThemePalette, WIN_FLAG_ALWAYS_ON_TOP,
    WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, app_badge_color,
    app_badge_tint, icon, open_window_request, parse_shell_config, query_shell_config_request,
    query_theme_request, set_shell_config_request,
};
pub use trusted::{
    InputOrigin, TrustedPromptSpec, UI_OP_TRUSTED_PROMPT_DISMISS, UI_OP_TRUSTED_PROMPT_POLL,
    UI_OP_TRUSTED_PROMPT_SHOW, parse_event_origin, trusted_prompt_dismiss_request,
    trusted_prompt_poll_request, trusted_prompt_show_request,
};
