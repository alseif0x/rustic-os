// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` semantic-first UI engine, embedded Unicode bitmap font,
//! 2D software surface renderer, and multi-window compositor for RusticOS (`ADR-0006`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod color;
pub mod compositor;
pub mod font;
pub mod semantic;
pub mod surface;

pub use color::{Color, PixelFormat};
pub use compositor::{
    ActionEvent, Desktop, MAX_WINDOWS, UiError, Window, WindowChrome, WindowSummary,
};
pub use font::{
    GLYPH_HEIGHT, GLYPH_WIDTH, GlyphLookup, TextStats, draw_text, lookup_glyph, measure_text,
};
pub use semantic::{NodeId, Role, SemanticNode, SemanticTree, WindowId};
pub use surface::{CaptureResult, DamageTracker, MAX_DAMAGE_RECTS, Rect, Surface};
