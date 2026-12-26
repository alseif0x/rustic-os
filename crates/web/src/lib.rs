// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Stage 1 isolated native browser engine for RusticOS (W1–W4).
//!
//! Zero external dependencies and zero `unsafe` code: provides URL parsing/resolution,
//! bounded HTML5 parsing, CSS style cascade, BMP/PPM image decoding, deterministic
//! block/inline layout with painter's-order display list, a step-budgeted sandboxed
//! JavaScript subset runtime, form encoding, and the [`WebPage`] semantic facade.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod canvas2d;
pub mod css;
pub mod dom;
pub mod dom_bridge;
pub mod engine;
pub mod error;
pub mod forms;
pub mod html;
pub mod image;
mod inflate;
mod jpeg;
pub mod js;
mod js_json;
pub mod layout;
pub mod layout_v9;
mod png;
pub mod svg;
pub mod typography;
pub mod url;
pub mod webp;

pub use crate::canvas2d::{
    Canvas2d, DEFAULT_CANVAS_HEIGHT, DEFAULT_CANVAS_WIDTH, MAX_CANVAS_HEIGHT, MAX_CANVAS_WIDTH,
    canvas_node_src,
};
pub use crate::css::{
    AlignItems, ComputedStyle, DisplayMode, Edges, FlexDirection, GridTrack, JustifyContent, Rgba,
    StyleSheet, compute_style, parse_color,
};
pub use crate::dom::{Dom, DomNode, ElementData, NodeId, NodeKind};
pub use crate::dom_bridge::{
    DomBridgeResult, DomOp, apply_dom_ops, origin_key, parse_dom_bridge_result, serialize_dom_job,
};
pub use crate::engine::{ClickOutcome, WebPage, WebSemanticNode};
pub use crate::error::WebError;
pub use crate::forms::{FormSubmission, HttpMethod, accessible_label, build_form_submission};
pub use crate::html::{MAX_HTML_DEPTH, decode_html_entities, parse_html};
pub use crate::image::{DecodedImage, MAX_IMAGE_DIM, decode_image};
pub use crate::js::{JsError, JsFetchHandler, JsRuntime, JsValue, MAX_CALL_DEPTH, MAX_STEPS};
pub use crate::layout::{
    CHAR_WIDTH, DrawCmd, LINE_HEIGHT, LayoutBox, LayoutResult, compute_layout,
};
pub use crate::layout_v9::{
    CssLength, OverflowMode, PositionMode, parse_css_length, parse_overflow_mode,
    parse_position_mode, resolve_length,
};
pub use crate::svg::{MAX_SVG_DIM, rasterize_svg_node, svg_node_src};
pub use crate::url::{ParsedUrl, parse_url, percent_encode_form, resolve_url};
pub use crate::webp::{decode_webp, is_webp};
