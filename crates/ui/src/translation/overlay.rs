// SPDX-License-Identifier: Apache-2.0
//! Opt-in Accessibility-Tree Translation Overlay (`#271`) over [`SemanticTree`].
//!
//! Preserves underlying `node_id` / `action_id`, side-by-side original labels, non-clipped
//! layout bounds across string expansion, keyboard focus order, and keyboard shortcuts while
//! unconditionally excluding password fields, `ADR-0007` Trusted System Prompts, and protected
//! vault surfaces.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::a11y_boot::{contains_secret_or_vault_marker, is_private_semantic_node};
use crate::color::Color;
use crate::font::{
    BidiLayout, GLYPH_HEIGHT, GLYPH_WIDTH, TextDirection, TextStats, draw_bidi_text,
    reorder_bidi_line,
};
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree};
use crate::surface::{Rect, Surface};

use super::{
    ExternalDisclosureReview, LanguageCode, NATIVE_TRANSLATION_SCHEMA, NativeTranslationEngine,
    ProtectedToken, TranslationError, TranslationExclusionReason, TranslationSurfaceKind,
    UncertaintyIndicator, compute_expansion_ratio_pct,
};

/// Security classification applied to a whole surface or an individual semantic node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SurfaceSecurityTag {
    #[default]
    Normal = 0,
    /// Password / passphrase / PIN masked input (`Role::PasswordInput` equivalent).
    PasswordInput = 1,
    /// `ADR-0007` hardware-only Trusted System Prompt surface.
    TrustedSystemPrompt = 2,
    /// Protected / vault / secret surface.
    ProtectedVault = 3,
}

/// Optional per-control metadata binding action identity, keyboard shortcut, and protection tag
/// to a [`SemanticNode`] inside an [`AccessibilityTranslationOverlay`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayControlSpec {
    pub node_id: NodeId,
    pub action_id: String,
    pub keyboard_shortcut: Option<String>,
    pub security_tag: SurfaceSecurityTag,
    pub protected: bool,
}

impl OverlayControlSpec {
    /// Creates a normal control spec binding `node_id` to canonical `action_id`.
    pub fn new(node_id: NodeId, action_id: impl Into<String>) -> Self {
        Self {
            node_id,
            action_id: action_id.into(),
            keyboard_shortcut: None,
            security_tag: SurfaceSecurityTag::Normal,
            protected: false,
        }
    }

    /// Attaches a keyboard shortcut that must remain unchanged across translation.
    pub fn with_shortcut(mut self, shortcut: impl Into<String>) -> Self {
        self.keyboard_shortcut = Some(shortcut.into());
        self
    }

    /// Marks this control with an explicit security exclusion tag.
    pub fn with_security_tag(mut self, tag: SurfaceSecurityTag) -> Self {
        self.security_tag = tag;
        if tag != SurfaceSecurityTag::Normal {
            self.protected = true;
        }
        self
    }
}

/// One node entry inside an [`AccessibilityTranslationOverlay`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslatedNodeEntry {
    pub node_id: NodeId,
    pub action_id: String,
    pub role: Role,
    pub original_label: String,
    pub translated_label: Option<String>,
    pub visual_label: Option<String>,
    pub bidi_layout: Option<BidiLayout>,
    pub direction: TextDirection,
    pub original_bounds: Rect,
    pub adapted_bounds: Rect,
    pub clipped: bool,
    pub expansion_ratio_pct: u32,
    pub keyboard_shortcut: Option<String>,
    pub focus_index: Option<usize>,
    pub uncertainty: Option<UncertaintyIndicator>,
    pub preserved_tokens: Vec<ProtectedToken>,
    pub excluded: bool,
    pub exclusion_reason: Option<TranslationExclusionReason>,
    pub side_by_side_original_accessible: bool,
}

/// Result of explicitly activating a control through the translation overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayActionDispatch {
    pub node_id: NodeId,
    pub action_id: String,
    pub original_label: String,
    pub translated_label: Option<String>,
    pub auto_submitted: bool,
}

/// Structured audit report summarizing an [`AccessibilityTranslationOverlay`] build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayTranslationReport {
    pub schema: &'static str,
    pub source_lang: LanguageCode,
    pub target_lang: LanguageCode,
    pub surface: TranslationSurfaceKind,
    pub enabled: bool,
    pub side_by_side_originals: bool,
    pub original_focus_order: Vec<NodeId>,
    pub overlay_focus_order: Vec<NodeId>,
    pub translated_node_count: usize,
    pub excluded_node_count: usize,
    pub translated_protected_nodes: usize,
    pub clipped_controls: usize,
    pub max_expansion_ratio_pct: u32,
    pub external_requests: u64,
    pub auto_submitted: bool,
}

/// Configuration options for [`AccessibilityTranslationOverlay::build`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayBuildOptions {
    pub source_lang: LanguageCode,
    pub target_lang: LanguageCode,
    pub surface: TranslationSurfaceKind,
    pub surface_security: SurfaceSecurityTag,
    pub side_by_side_originals: bool,
    pub external_disclosure: Option<ExternalDisclosureReview>,
}

impl OverlayBuildOptions {
    /// Creates standard opt-in overlay options with side-by-side originals enabled.
    pub fn new(
        source_lang: LanguageCode,
        target_lang: LanguageCode,
        surface: TranslationSurfaceKind,
    ) -> Self {
        Self {
            source_lang,
            target_lang,
            surface,
            surface_security: SurfaceSecurityTag::Normal,
            side_by_side_originals: true,
            external_disclosure: None,
        }
    }

    /// Sets an explicit surface security tag (`PasswordInput`, `TrustedSystemPrompt`, `ProtectedVault`).
    pub fn with_security_tag(mut self, tag: SurfaceSecurityTag) -> Self {
        self.surface_security = tag;
        self
    }
}

/// Opt-in accessibility-tree translation overlay preserving semantic action identity,
/// side-by-side originals, focus order, shortcuts, and non-clipped bounds.
#[derive(Clone, Debug)]
pub struct AccessibilityTranslationOverlay {
    enabled: bool,
    side_by_side_originals: bool,
    source_lang: LanguageCode,
    target_lang: LanguageCode,
    surface: TranslationSurfaceKind,
    surface_security: SurfaceSecurityTag,
    viewport: Rect,
    original_focus_order: Vec<NodeId>,
    entries: Vec<TranslatedNodeEntry>,
    external_requests: u64,
}

impl AccessibilityTranslationOverlay {
    /// Builds an opt-in translation overlay over `tree` using `options`.
    ///
    /// If `options.surface_security` is `TrustedSystemPrompt` or `ProtectedVault`, or if `tree`
    /// is detected as an `ADR-0007` Trusted System Prompt, EVERY node is strictly excluded
    /// (`translated_protected_nodes == 0`, `translated_node_count == 0`).
    pub fn build(
        engine: &mut NativeTranslationEngine,
        tree: &SemanticTree,
        controls: &[OverlayControlSpec],
        options: &OverlayBuildOptions,
    ) -> Result<Self, TranslationError> {
        let source_lang = options.source_lang;
        let target_lang = options.target_lang;
        let surface = options.surface;
        let surface_security = options.surface_security;
        let side_by_side_originals = options.side_by_side_originals;
        let external_disclosure = options.external_disclosure.as_ref();
        let tree_is_trusted_prompt = surface_security == SurfaceSecurityTag::TrustedSystemPrompt
            || is_trusted_prompt_tree(tree);
        let eff_surface_security = if tree_is_trusted_prompt {
            SurfaceSecurityTag::TrustedSystemPrompt
        } else {
            surface_security
        };

        let viewport = tree
            .get(tree.root)
            .map(|r| r.bounds)
            .unwrap_or_else(|| Rect::new(0, 0, 1024, 768));
        let original_focus_order = tree.focusable_ids();
        let ordered_ids = tree.ordered_ids();

        // Check pack/disclosure policy only when at least one non-protected node exists.
        let has_translatable_node = ordered_ids.iter().any(|&nid| {
            tree.get(nid).is_some_and(|node| {
                let spec = controls.iter().find(|c| c.node_id == nid);
                node_exclusion_reason(node, spec, eff_surface_security).is_none()
                    && !node_source_label(node).trim().is_empty()
            })
        });

        let mut external_requests = 0u64;
        if has_translatable_node {
            let provider =
                engine.resolve_provider(source_lang, target_lang, surface, external_disclosure)?;
            if provider == super::TranslationProvider::ExternalDisclosed {
                engine.external_requests = engine.external_requests.saturating_add(1);
                external_requests = 1;
            }
        }

        let direction = target_lang.direction();
        let mut entries = Vec::with_capacity(ordered_ids.len());

        for nid in ordered_ids {
            let Some(node) = tree.get(nid) else {
                continue;
            };
            let spec = controls.iter().find(|c| c.node_id == nid);
            let action_id = spec
                .map(|s| s.action_id.clone())
                .unwrap_or_else(|| default_action_id(node));
            let keyboard_shortcut = spec.and_then(|s| s.keyboard_shortcut.clone());
            let focus_index = original_focus_order.iter().position(|&fid| fid == nid);
            let original_label = node_source_label(node);

            if let Some(reason) = node_exclusion_reason(node, spec, eff_surface_security) {
                entries.push(TranslatedNodeEntry {
                    node_id: nid,
                    action_id,
                    role: node.role,
                    original_label,
                    translated_label: None,
                    visual_label: None,
                    bidi_layout: None,
                    direction: TextDirection::Ltr,
                    original_bounds: node.bounds,
                    adapted_bounds: node.bounds,
                    clipped: false,
                    expansion_ratio_pct: 100,
                    keyboard_shortcut,
                    focus_index,
                    uncertainty: None,
                    preserved_tokens: Vec::new(),
                    excluded: true,
                    exclusion_reason: Some(reason),
                    side_by_side_original_accessible: true,
                });
                continue;
            }

            if original_label.trim().is_empty() {
                entries.push(TranslatedNodeEntry {
                    node_id: nid,
                    action_id,
                    role: node.role,
                    original_label,
                    translated_label: None,
                    visual_label: None,
                    bidi_layout: None,
                    direction,
                    original_bounds: node.bounds,
                    adapted_bounds: node.bounds,
                    clipped: false,
                    expansion_ratio_pct: 100,
                    keyboard_shortcut,
                    focus_index,
                    uncertainty: None,
                    preserved_tokens: Vec::new(),
                    excluded: false,
                    exclusion_reason: None,
                    side_by_side_original_accessible: true,
                });
                continue;
            }

            let (translated, uncertainty, preserved_tokens, _overrides) =
                engine.translate_preserving_tokens(&original_label, source_lang, target_lang);
            let bidi = reorder_bidi_line(&translated, direction);
            let visual = bidi.visual.clone();
            let expansion_ratio_pct = compute_expansion_ratio_pct(&original_label, &translated);
            let (adapted_bounds, clipped) =
                adapt_bounds_for_label(node.bounds, &visual, viewport, side_by_side_originals);

            entries.push(TranslatedNodeEntry {
                node_id: nid,
                action_id,
                role: node.role,
                original_label,
                translated_label: Some(translated),
                visual_label: Some(visual),
                bidi_layout: Some(bidi),
                direction,
                original_bounds: node.bounds,
                adapted_bounds,
                clipped,
                expansion_ratio_pct,
                keyboard_shortcut,
                focus_index,
                uncertainty: Some(uncertainty),
                preserved_tokens,
                excluded: false,
                exclusion_reason: None,
                side_by_side_original_accessible: true,
            });
        }

        Ok(Self {
            enabled: true,
            side_by_side_originals,
            source_lang,
            target_lang,
            surface,
            surface_security: eff_surface_security,
            viewport,
            original_focus_order,
            entries,
            external_requests,
        })
    }

    /// Toggles opt-in overlay visibility without mutating underlying semantic controls.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Toggles side-by-side original display mode (originals remain accessible in all modes).
    pub fn set_side_by_side_originals(&mut self, side_by_side: bool) {
        self.side_by_side_originals = side_by_side;
    }

    /// Returns all translated and excluded node entries in deterministic pre-order.
    pub fn entries(&self) -> &[TranslatedNodeEntry] {
        &self.entries
    }

    /// Looks up one node entry by [`NodeId`].
    pub fn entry(&self, node_id: NodeId) -> Option<&TranslatedNodeEntry> {
        self.entries.iter().find(|e| e.node_id == node_id)
    }

    /// Returns the overlay focus order (guaranteed identical to original `SemanticTree` focus order).
    pub fn overlay_focus_order(&self) -> Vec<NodeId> {
        let mut focusable: Vec<(usize, NodeId)> = self
            .entries
            .iter()
            .filter_map(|e| e.focus_index.map(|idx| (idx, e.node_id)))
            .collect();
        focusable.sort_by_key(|&(idx, _)| idx);
        focusable.into_iter().map(|(_, nid)| nid).collect()
    }

    /// Resolves a keyboard shortcut to its underlying `(node_id, action_id)` identically to the
    /// untranslated form.
    pub fn resolve_shortcut(&self, shortcut: &str) -> Option<(NodeId, &str)> {
        self.entries.iter().find_map(|e| {
            e.keyboard_shortcut
                .as_deref()
                .filter(|sc| sc.eq_ignore_ascii_case(shortcut))
                .map(|_| (e.node_id, e.action_id.as_str()))
        })
    }

    /// Activates the underlying control identity for `node_id` after explicit user input.
    /// Never auto-submits.
    pub fn activate_node(
        &self,
        node_id: NodeId,
    ) -> Result<OverlayActionDispatch, TranslationError> {
        let Some(entry) = self.entry(node_id) else {
            return Err(TranslationError::EmptySelection);
        };
        Ok(OverlayActionDispatch {
            node_id: entry.node_id,
            action_id: entry.action_id.clone(),
            original_label: entry.original_label.clone(),
            translated_label: if self.enabled {
                entry.translated_label.clone()
            } else {
                None
            },
            auto_submitted: false,
        })
    }

    /// Updates a dynamic label (such as `"Status: 3 items {sync_id}"`) in place while preserving
    /// `node_id`, `action_id`, focus order, shortcuts, and security exclusions.
    pub fn update_dynamic_label(
        &mut self,
        engine: &mut NativeTranslationEngine,
        node_id: NodeId,
        new_label: &str,
    ) -> Result<&TranslatedNodeEntry, TranslationError> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.node_id == node_id)
            .ok_or(TranslationError::EmptySelection)?;

        if self.entries[idx].excluded
            || self.surface_security != SurfaceSecurityTag::Normal
            || contains_secret_or_vault_marker(new_label)
        {
            return Err(TranslationError::ProtectedSurface {
                reason: self.entries[idx]
                    .exclusion_reason
                    .unwrap_or(TranslationExclusionReason::SecretMarkerDetected),
                detail: "dynamic_update_refused_on_protected_node",
            });
        }

        let _ = engine.resolve_provider(self.source_lang, self.target_lang, self.surface, None)?;
        let (translated, uncertainty, preserved_tokens, _) =
            engine.translate_preserving_tokens(new_label, self.source_lang, self.target_lang);
        let direction = self.target_lang.direction();
        let bidi = reorder_bidi_line(&translated, direction);
        let visual = bidi.visual.clone();
        let expansion = compute_expansion_ratio_pct(new_label, &translated);
        let orig_bounds = self.entries[idx].original_bounds;
        let (adapted_bounds, clipped) = adapt_bounds_for_label(
            orig_bounds,
            &visual,
            self.viewport,
            self.side_by_side_originals,
        );

        let entry = &mut self.entries[idx];
        entry.original_label = String::from(new_label);
        entry.translated_label = Some(translated);
        entry.visual_label = Some(visual);
        entry.bidi_layout = Some(bidi);
        entry.direction = direction;
        entry.adapted_bounds = adapted_bounds;
        entry.clipped = clipped;
        entry.expansion_ratio_pct = expansion;
        entry.uncertainty = Some(uncertainty);
        entry.preserved_tokens = preserved_tokens;
        entry.side_by_side_original_accessible = true;
        Ok(&self.entries[idx])
    }

    /// Renders all translated visual labels onto `surface` via BiDi-aware 8x16 glyph rendering,
    /// returning aggregate [`TextStats`] (`replaced_count == 0` for supported LTR + Arabic/Hebrew).
    pub fn render_overlay_preview(&self, surface: &mut Surface) -> TextStats {
        let mut total_codepoints = 0u32;
        let mut total_replaced = 0u32;
        let mut max_w = 0u32;
        let mut max_h = 0u32;

        for entry in &self.entries {
            let Some(ref label) = entry.translated_label else {
                continue;
            };
            if entry.excluded || !self.enabled {
                continue;
            }
            let (stats, _) = draw_bidi_text(
                surface,
                entry.adapted_bounds.x,
                entry.adapted_bounds.y,
                Color::TEXT_PRIMARY,
                label,
                entry.direction,
                Some(entry.adapted_bounds),
            );
            total_codepoints = total_codepoints.saturating_add(stats.codepoints);
            total_replaced = total_replaced.saturating_add(stats.replaced_count);
            max_w = max_w.max(stats.width);
            max_h = max_h.max(stats.height);
        }

        TextStats {
            width: max_w,
            height: max_h,
            codepoints: total_codepoints,
            replaced_count: total_replaced,
        }
    }

    /// Produces a structured summary report for tests, telemetry, and accessibility verification.
    pub fn report(&self) -> OverlayTranslationReport {
        let overlay_focus_order = self.overlay_focus_order();
        let translated_node_count = self
            .entries
            .iter()
            .filter(|e| !e.excluded && e.translated_label.is_some())
            .count();
        let excluded_node_count = self.entries.iter().filter(|e| e.excluded).count();
        let translated_protected_nodes = self
            .entries
            .iter()
            .filter(|e| e.excluded && e.translated_label.is_some())
            .count();
        let clipped_controls = self.entries.iter().filter(|e| e.clipped).count();
        let max_expansion_ratio_pct = self
            .entries
            .iter()
            .map(|e| e.expansion_ratio_pct)
            .max()
            .unwrap_or(100);

        OverlayTranslationReport {
            schema: NATIVE_TRANSLATION_SCHEMA,
            source_lang: self.source_lang,
            target_lang: self.target_lang,
            surface: self.surface,
            enabled: self.enabled,
            side_by_side_originals: self.side_by_side_originals,
            original_focus_order: self.original_focus_order.clone(),
            overlay_focus_order,
            translated_node_count,
            excluded_node_count,
            translated_protected_nodes,
            clipped_controls,
            max_expansion_ratio_pct,
            external_requests: self.external_requests,
            auto_submitted: false,
        }
    }
}

fn node_source_label(node: &SemanticNode) -> String {
    if !node.text.is_empty() {
        node.text.clone()
    } else {
        node.name.clone()
    }
}

fn default_action_id(node: &SemanticNode) -> String {
    if let Some(first) = node.actions.first() {
        format!("{}:{}", node.role.as_str(), first)
    } else {
        format!("{}:node_{}", node.role.as_str(), node.id)
    }
}

fn is_trusted_prompt_tree(tree: &SemanticTree) -> bool {
    tree.nodes.iter().any(|n| {
        let lower_name = n.name.to_ascii_lowercase();
        lower_name.contains("trusted system prompt")
            || lower_name.contains("trusted prompt")
            || lower_name.contains("adr-0007")
            || lower_name.contains("adr0007")
            || n.actions.iter().any(|a| {
                a.eq_ignore_ascii_case("trusted_prompt")
                    || a.eq_ignore_ascii_case("hardware_only")
                    || a.eq_ignore_ascii_case("hardware_confirm")
                    || a.eq_ignore_ascii_case("human_only")
                    || a.eq_ignore_ascii_case("adr0007")
            })
    })
}

fn node_exclusion_reason(
    node: &SemanticNode,
    spec: Option<&OverlayControlSpec>,
    surface_security: SurfaceSecurityTag,
) -> Option<TranslationExclusionReason> {
    match surface_security {
        SurfaceSecurityTag::TrustedSystemPrompt => {
            return Some(TranslationExclusionReason::TrustedSystemPrompt);
        }
        SurfaceSecurityTag::ProtectedVault => {
            return Some(TranslationExclusionReason::ProtectedOrVaultSurface);
        }
        SurfaceSecurityTag::PasswordInput => {
            return Some(TranslationExclusionReason::PasswordField);
        }
        SurfaceSecurityTag::Normal => {}
    }
    if let Some(s) = spec {
        match s.security_tag {
            SurfaceSecurityTag::PasswordInput => {
                return Some(TranslationExclusionReason::PasswordField);
            }
            SurfaceSecurityTag::TrustedSystemPrompt => {
                return Some(TranslationExclusionReason::TrustedSystemPrompt);
            }
            SurfaceSecurityTag::ProtectedVault => {
                return Some(TranslationExclusionReason::ProtectedOrVaultSurface);
            }
            SurfaceSecurityTag::Normal if s.protected => {
                return Some(TranslationExclusionReason::ProtectedOrVaultSurface);
            }
            SurfaceSecurityTag::Normal => {}
        }
    }
    if node.actions.iter().any(|a| {
        a.eq_ignore_ascii_case("password")
            || a.eq_ignore_ascii_case("masked")
            || a.eq_ignore_ascii_case("hidden_input")
    }) {
        return Some(TranslationExclusionReason::PasswordField);
    }
    if is_private_semantic_node(node) {
        if node.role == Role::TextInput {
            return Some(TranslationExclusionReason::PasswordField);
        }
        return Some(TranslationExclusionReason::ProtectedOrVaultSurface);
    }
    if contains_secret_or_vault_marker(&node.name)
        || contains_secret_or_vault_marker(&node.text)
        || contains_secret_or_vault_marker(&node.value)
        || contains_secret_or_vault_marker(&node.href)
    {
        return Some(TranslationExclusionReason::SecretMarkerDetected);
    }
    None
}

/// Adapts `original_bounds` to fit expanded translated text cleanly (growing width up to the
/// available viewport and wrapping onto additional rows if needed) without clipping.
fn adapt_bounds_for_label(
    original: Rect,
    visual_label: &str,
    viewport: Rect,
    side_by_side_originals: bool,
) -> (Rect, bool) {
    let chars = visual_label.chars().count() as u32;
    let needed_w = chars.saturating_mul(GLYPH_WIDTH).saturating_add(16);
    let max_avail_w = viewport
        .right()
        .saturating_sub(original.x)
        .max(original.w as i32) as u32;
    let adapted_w = original
        .w
        .max(needed_w)
        .min(max_avail_w.max(GLYPH_WIDTH * 4));
    let cols_per_line = (adapted_w / GLYPH_WIDTH).max(1);
    let wrapped_lines = chars.div_ceil(cols_per_line).max(1);
    let extra_row = u32::from(side_by_side_originals);
    let needed_h = wrapped_lines
        .saturating_add(extra_row)
        .saturating_mul(GLYPH_HEIGHT)
        .saturating_add(8);
    let adapted_h = original.h.max(needed_h);
    let adapted = Rect::new(original.x, original.y, adapted_w, adapted_h);
    let capacity_chars = (adapted_w / GLYPH_WIDTH).saturating_mul(adapted_h / GLYPH_HEIGHT);
    let clipped = capacity_chars < chars;
    (adapted, clipped)
}
