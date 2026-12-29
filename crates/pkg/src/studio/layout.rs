// SPDX-License-Identifier: Apache-2.0
//! Visual Layout Editor for RusticOS Studio (`#286`).
//!
//! Edits window dimensions, widget geometry, display captions, and accessibility metadata
//! while strictly preserving hand-written custom source logic byte-for-byte.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::dna::{UiControlDecl, validate_dna};
use crate::studio::wizard::{StudioProject, extract_custom_logic_block};
use crate::studio::{
    LAYOUT_END_MARKER, LAYOUT_START_MARKER, MAX_STUDIO_WIDGETS, StudioError, is_valid_studio_ident,
    is_valid_studio_text,
};

/// Minimum window dimensions accepted by [`VisualLayoutEditor`].
const MIN_WINDOW_WIDTH: u32 = 240;
const MIN_WINDOW_HEIGHT: u32 = 160;
const MAX_WINDOW_DIM: u32 = 7680;

/// Widget bounding rectangle inside the application window canvas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    /// Validates non-zero dimensions and containment inside `(canvas_w, canvas_h)`.
    pub fn validate(&self, canvas_w: u32, canvas_h: u32) -> Result<(), StudioError> {
        if self.width == 0 || self.height == 0 {
            return Err(StudioError::InvalidGeometry(
                "widget width and height must be greater than zero",
            ));
        }
        let right = self
            .x
            .checked_add(self.width)
            .ok_or(StudioError::InvalidGeometry("widget x + width overflow"))?;
        let bottom = self
            .y
            .checked_add(self.height)
            .ok_or(StudioError::InvalidGeometry("widget y + height overflow"))?;
        if right > canvas_w || bottom > canvas_h {
            return Err(StudioError::InvalidGeometry(
                "widget bounds exceed window canvas dimensions",
            ));
        }
        Ok(())
    }
}

/// Visual widget metadata synchronized with `ApplicationDna::ui_controls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutWidget {
    pub id: String,
    pub role: String,
    pub label: String,
    pub a11y_label: String,
    pub shortcut: Option<String>,
    pub bounds: Rect,
}

/// Application window canvas and widget layout edited by [`VisualLayoutEditor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowLayout {
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub widgets: Vec<LayoutWidget>,
}

impl WindowLayout {
    /// Validates window bounds, widget uniqueness, geometry containment, and accessibility labels.
    pub fn validate(&self) -> Result<(), StudioError> {
        if !is_valid_studio_text(&self.title) {
            return Err(StudioError::InvalidGeometry("window title cannot be blank"));
        }
        if self.width < MIN_WINDOW_WIDTH
            || self.height < MIN_WINDOW_HEIGHT
            || self.width > MAX_WINDOW_DIM
            || self.height > MAX_WINDOW_DIM
        {
            return Err(StudioError::InvalidGeometry(
                "window dimensions out of valid range",
            ));
        }
        if self.widgets.len() > MAX_STUDIO_WIDGETS {
            return Err(StudioError::TooManyWidgets);
        }
        let mut seen = BTreeSet::new();
        for w in &self.widgets {
            if !is_valid_studio_ident(&w.id) {
                return Err(StudioError::InvalidIdentifier(w.id.clone()));
            }
            if !is_valid_studio_ident(&w.role) {
                return Err(StudioError::InvalidIdentifier(w.role.clone()));
            }
            if !seen.insert(w.id.as_str()) {
                return Err(StudioError::DuplicateWidgetId(w.id.clone()));
            }
            if !is_valid_studio_text(&w.label) {
                return Err(StudioError::InvalidIdentifier(w.id.clone()));
            }
            if !is_valid_studio_text(&w.a11y_label) {
                return Err(StudioError::BlankAccessibilityLabel(w.id.clone()));
            }
            if let Some(ref sc) = w.shortcut
                && !is_valid_studio_text(sc)
            {
                return Err(StudioError::InvalidIdentifier(sc.clone()));
            }
            w.bounds.validate(self.width, self.height)?;
        }
        Ok(())
    }
}

/// Verification receipt emitted after every visual layout edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisualEditReport {
    pub widget_id: Option<String>,
    pub updated_layout_file: String,
    pub updated_main_file: String,
    pub custom_logic_sha256_before: [u8; 32],
    pub custom_logic_sha256_after: [u8; 32],
    /// Guaranteed `true` on every `Ok` return; verified by byte-exact marker block comparison.
    pub hand_written_logic_preserved: bool,
    pub accessible_metadata_valid: bool,
}

/// Visual layout editor that updates window/widget geometry and accessible metadata without
/// disturbing hand-written custom source logic.
pub struct VisualLayoutEditor;

impl VisualLayoutEditor {
    /// Resizes the window canvas after checking all existing widgets still fit inside it.
    pub fn resize_window(
        project: &mut StudioProject,
        width: u32,
        height: u32,
    ) -> Result<VisualEditReport, StudioError> {
        let mut candidate = project.layout.clone();
        candidate.width = width;
        candidate.height = height;
        apply_validated_layout(project, candidate, None)
    }

    /// Moves and/or resizes a single widget inside the project's window canvas.
    pub fn move_and_resize_widget(
        project: &mut StudioProject,
        widget_id: &str,
        bounds: Rect,
    ) -> Result<VisualEditReport, StudioError> {
        let mut candidate = project.layout.clone();
        let widget = candidate
            .widgets
            .iter_mut()
            .find(|w| w.id == widget_id)
            .ok_or_else(|| StudioError::WidgetNotFound(widget_id.to_string()))?;
        widget.bounds = bounds;
        apply_validated_layout(project, candidate, Some(widget_id.to_string()))
    }

    /// Updates visible caption, accessibility label, and optional keyboard shortcut for a widget.
    pub fn update_widget_labels(
        project: &mut StudioProject,
        widget_id: &str,
        visible_label: Option<&str>,
        a11y_label: &str,
        shortcut: Option<&str>,
    ) -> Result<VisualEditReport, StudioError> {
        let mut candidate = project.layout.clone();
        let widget = candidate
            .widgets
            .iter_mut()
            .find(|w| w.id == widget_id)
            .ok_or_else(|| StudioError::WidgetNotFound(widget_id.to_string()))?;
        if let Some(vis) = visible_label {
            widget.label = vis.to_string();
        }
        widget.a11y_label = a11y_label.to_string();
        widget.shortcut = shortcut.map(ToString::to_string);
        apply_validated_layout(project, candidate, Some(widget_id.to_string()))
    }

    /// Adds a new accessible widget to the window layout and synchronizes DNA + generated UI block.
    pub fn add_widget(
        project: &mut StudioProject,
        widget: LayoutWidget,
    ) -> Result<VisualEditReport, StudioError> {
        let widget_id = widget.id.clone();
        let mut candidate = project.layout.clone();
        candidate.widgets.push(widget);
        apply_validated_layout(project, candidate, Some(widget_id))
    }
}

fn apply_validated_layout(
    project: &mut StudioProject,
    candidate_layout: WindowLayout,
    widget_id: Option<String>,
) -> Result<VisualEditReport, StudioError> {
    candidate_layout.validate()?;

    let existing_main = project
        .source_files
        .get("src/main.rs")
        .ok_or_else(|| StudioError::FileNotFound(String::from("src/main.rs")))?
        .clone();

    // Capture exact hand-written custom logic bytes BEFORE performing any edit.
    let before_custom_bytes = extract_custom_logic_block(&existing_main)?
        .as_bytes()
        .to_vec();
    let custom_logic_sha256_before: [u8; 32] = Sha256::digest(&before_custom_bytes).into();

    // Build candidate ApplicationDna with synchronized accessible UI controls and validate fail-closed.
    let mut candidate_dna = project.dna.clone();
    candidate_dna.ui_controls = candidate_layout
        .widgets
        .iter()
        .map(|w| UiControlDecl {
            id: w.id.clone(),
            a11y_label: w.a11y_label.clone(),
            role: w.role.clone(),
            shortcut: w.shortcut.clone(),
        })
        .collect();
    validate_dna(&candidate_dna)?;

    // Splice ONLY the Studio-managed layout block inside `src/main.rs`.
    let updated_main = replace_layout_block(&existing_main, &candidate_layout)?;
    let updated_ui = render_layout_ui_file(&candidate_layout);

    // Verify byte-exact preservation of the hand-written custom logic block AFTER splicing.
    let after_custom_bytes = extract_custom_logic_block(&updated_main)?
        .as_bytes()
        .to_vec();
    let custom_logic_sha256_after: [u8; 32] = Sha256::digest(&after_custom_bytes).into();
    if before_custom_bytes != after_custom_bytes
        || custom_logic_sha256_before != custom_logic_sha256_after
    {
        return Err(StudioError::CustomLogicCorrupted);
    }

    // Commit atomically after all invariants pass.
    project.layout = candidate_layout;
    project.dna = candidate_dna;
    project
        .source_files
        .insert(String::from("src/main.rs"), updated_main);
    project
        .source_files
        .insert(String::from("ui/layout.ui"), updated_ui);

    Ok(VisualEditReport {
        widget_id,
        updated_layout_file: String::from("ui/layout.ui"),
        updated_main_file: String::from("src/main.rs"),
        custom_logic_sha256_before,
        custom_logic_sha256_after,
        hand_written_logic_preserved: true,
        accessible_metadata_valid: true,
    })
}

fn replace_layout_block(source: &str, layout: &WindowLayout) -> Result<String, StudioError> {
    let start_idx = source
        .find(LAYOUT_START_MARKER)
        .ok_or_else(|| StudioError::MissingLayoutMarkers(String::from("src/main.rs")))?;
    let end_rel = source[start_idx..]
        .find(LAYOUT_END_MARKER)
        .ok_or_else(|| StudioError::MissingLayoutMarkers(String::from("src/main.rs")))?;
    let end_idx = start_idx + end_rel + LAYOUT_END_MARKER.len();

    let replacement = render_layout_block(layout);
    let mut out = String::with_capacity(source.len() + replacement.len());
    out.push_str(&source[..start_idx]);
    out.push_str(&replacement);
    out.push_str(&source[end_idx..]);
    Ok(out)
}

pub(crate) fn render_layout_block(layout: &WindowLayout) -> String {
    let mut out = format!(
        "{LAYOUT_START_MARKER}\n\
         fn build_layout() {{\n\
             let window_title = \"{}\";\n\
             let window_w = {};\n\
             let window_h = {};\n",
        escape_quotes(&layout.title),
        layout.width,
        layout.height,
    );
    for w in &layout.widgets {
        let sc = w.shortcut.as_deref().unwrap_or("none");
        out.push_str(&format!(
            "    emit widget(\"{}\", \"{}\", \"{}\", \"{}\", \"{}\", {}, {}, {}, {});\n",
            escape_quotes(&w.id),
            escape_quotes(&w.role),
            escape_quotes(&w.label),
            escape_quotes(&w.a11y_label),
            escape_quotes(sc),
            w.bounds.x,
            w.bounds.y,
            w.bounds.width,
            w.bounds.height,
        ));
    }
    out.push_str("}\n");
    out.push_str(LAYOUT_END_MARKER);
    out
}

pub(crate) fn render_layout_ui_file(layout: &WindowLayout) -> String {
    let mut out = format!(
        "window \"{}\" {}x{}\n",
        escape_quotes(&layout.title),
        layout.width,
        layout.height,
    );
    for w in &layout.widgets {
        let sc = w.shortcut.as_deref().unwrap_or("none");
        out.push_str(&format!(
            "widget {} role={} rect=({},{},{},{}) label=\"{}\" a11y=\"{}\" shortcut=\"{}\"\n",
            w.id,
            w.role,
            w.bounds.x,
            w.bounds.y,
            w.bounds.width,
            w.bounds.height,
            escape_quotes(&w.label),
            escape_quotes(&w.a11y_label),
            escape_quotes(sc),
        ));
    }
    out
}

fn escape_quotes(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}
