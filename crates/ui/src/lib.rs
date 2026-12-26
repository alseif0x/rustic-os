// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` semantic-first UI engine, embedded Unicode bitmap font,
//! 2D software surface renderer, and multi-window compositor for RusticOS (`ADR-0006`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod blur;
pub mod color;
pub mod compositor;
pub mod draw;
pub mod font;
pub mod glyph_atlas;
pub mod gradient;
pub mod hid_report;
pub mod input;
pub mod png_enc;
pub mod ps2;
pub mod semantic;
pub mod shadow;
pub mod surface;
pub mod ttf;

pub use color::{Color, PixelFormat, blend_argb_over_opaque};
pub use compositor::{
    ActionEvent, DESKTOP_CONTEXT_ITEMS, Desktop, DesktopMenuItem, DesktopNotification,
    DesktopOutcome, LAUNCHER_BUTTONS, LauncherButton, MAX_CLIPBOARD_BYTES, MAX_NOTIFICATIONS,
    MAX_WINDOWS, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH, PowerStatus, SYSTEM_TRAY_BUTTONS, ThemeMode,
    TrayButton, UiError, WORKSPACE_COUNT, Window, WindowChrome, WindowSnap, WindowSummary,
};
pub use font::{
    GLYPH_HEIGHT, GLYPH_WIDTH, GlyphLookup, TextStats, draw_text, draw_text_aa, lookup_glyph,
    measure_text,
};
pub use glyph_atlas::{
    AtlasStats, DEFAULT_ATLAS_CAPACITY, DEFAULT_MONO_FONT_PX, DEFAULT_UI_FONT_PX, FontFamily,
    GlyphAtlas, TypographyEngine, scaled_px_size,
};
pub use input::{
    ABS_MAX, ABS_X, ABS_Y, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, CURSOR_H, CURSOR_W, DeadKey, EV_ABS,
    EV_KEY, EV_REL, EV_SYN, InputEvent, KEY_DELETE, KEY_END, KEY_HOME, KEY_LEFTMETA, KEY_PAGEDOWN,
    KEY_PAGEUP, KEY_RIGHTMETA, KEY_SYSRQ, KeyKind, Keymap, Modifiers, MouseButton, PointerState,
    REL_WHEEL, REL_X, REL_Y, decode_evdev, draw_cursor, evdev_key_to_kind, translate_key,
};
pub use png_enc::{encode_rgb_png, encode_surface_png};
pub use ps2::{Ps2Decoder, Ps2MouseDecoder, Ps2MousePacket};
pub use semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
pub use surface::{CaptureResult, DamageTracker, MAX_DAMAGE_RECTS, Rect, Surface};
pub use ttf::{RasterizedGlyph, TtfError, TtfFont, build_demo_sfnt_font, draw_ttf_text};
