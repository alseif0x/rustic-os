// SPDX-License-Identifier: Apache-2.0
//! Morph Reversible Semantic Layouts session engine, visual editing, validated offline
//! text-to-layout proposals, non-mutating preview, one-key reset (`Super+Alt+M`), schema
//! upgrade reconciliation, and layout materialization (`#297`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::semantic::{SemanticNode, SemanticTree};
use crate::surface::Rect;

pub use super::morph_contract::{
    MorphControlOverride, MorphControlProtection, MorphControlSpec, MorphCustomizationMask,
    MorphEffectiveLayout, MorphLayoutContract, MorphPreset, MorphRenderedControl, MorphUserProfile,
    MorphVisualEdit, PinnedActionKind,
};
use super::morph_verify::encode_morph_profile;
use super::{
    ComposableError, MAX_MORPH_OVERRIDES, MORPH_RESET_SHORTCUT, MORPH_SCHEMA,
    SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL,
};

/// Non-mutating layout preview produced before committing visual edits or text proposals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphPreview {
    pub effective: MorphEffectiveLayout,
    pub visible_count: usize,
    pub hidden_count: usize,
    pub relabeled_count: usize,
    pub applied: bool,
    pub simplified_layout_is_not_access_control: bool,
}

/// Deterministic offline text-to-layout proposal (validated, preview-only until committed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphLayoutProposal {
    pub prompt: String,
    pub proposed_preset: MorphPreset,
    pub proposed_edits: Vec<MorphVisualEdit>,
    pub candidate_profile: MorphUserProfile,
    pub preview: MorphPreview,
    pub deterministic_offline: bool,
    pub preview_only: bool,
}

/// Report emitted when one-key reset (`Super+Alt+M`) or explicit reset restores defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphResetReport {
    pub shortcut_used: String,
    pub previous_preset: MorphPreset,
    pub restored_preset: MorphPreset,
    pub cleared_overrides: usize,
    pub document_state_untouched: bool,
    pub effective: MorphEffectiveLayout,
}

/// Report emitted when reconciling a user profile against an upgraded app [`MorphLayoutContract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphUpgradeReport {
    pub from_version: u32,
    pub to_version: u32,
    pub missing_controls: Vec<String>,
    pub retained_overrides: usize,
    pub safe_fallback_applied: bool,
    pub mandatory_controls_intact: bool,
}

/// Active Morph customization session for one application window.
#[derive(Clone, Debug)]
pub struct MorphSession {
    pub contract: MorphLayoutContract,
    pub default_preset: MorphPreset,
    pub profile: MorphUserProfile,
    pub last_known_good_serialized: String,
}

impl MorphSession {
    pub fn new(
        contract: MorphLayoutContract,
        default_preset: MorphPreset,
    ) -> Result<Self, ComposableError> {
        contract.validate()?;
        let profile = MorphUserProfile::default_for(&contract, default_preset);
        let last_known_good_serialized = encode_morph_profile(&profile);
        Ok(Self {
            contract,
            default_preset,
            profile,
            last_known_good_serialized,
        })
    }

    /// Evaluates `edit` on a cloned profile without mutating `self`.
    pub fn preview_edit(
        &self,
        edit: MorphVisualEdit,
        viewport: (u32, u32),
    ) -> Result<MorphPreview, ComposableError> {
        let mut candidate = self.profile.clone();
        apply_edit_to_profile(&self.contract, &mut candidate, edit)?;
        self.preview_profile(&candidate, viewport)
    }

    /// Non-mutating preview for a full candidate profile.
    pub fn preview_profile(
        &self,
        candidate: &MorphUserProfile,
        viewport: (u32, u32),
    ) -> Result<MorphPreview, ComposableError> {
        let effective = materialize_layout(&self.contract, candidate, viewport)?;
        let visible_count = effective.controls.iter().filter(|c| c.visible).count();
        let hidden_count = effective.controls.len().saturating_sub(visible_count);
        let relabeled_count = candidate
            .overrides
            .iter()
            .filter(|o| o.custom_label.is_some())
            .count();
        Ok(MorphPreview {
            effective,
            visible_count,
            hidden_count,
            relabeled_count,
            applied: false,
            simplified_layout_is_not_access_control: SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL,
        })
    }

    /// Applies one visual editor action and checkpoints `last_known_good_serialized`.
    pub fn apply_visual_edit(
        &mut self,
        edit: MorphVisualEdit,
        viewport: (u32, u32),
    ) -> Result<MorphEffectiveLayout, ComposableError> {
        let mut candidate = self.profile.clone();
        apply_edit_to_profile(&self.contract, &mut candidate, edit)?;
        self.commit_profile(candidate, viewport)
    }

    /// Validates and commits `candidate`, saving a verified atomic snapshot.
    pub fn commit_profile(
        &mut self,
        candidate: MorphUserProfile,
        viewport: (u32, u32),
    ) -> Result<MorphEffectiveLayout, ComposableError> {
        let effective = materialize_layout(&self.contract, &candidate, viewport)?;
        self.last_known_good_serialized = encode_morph_profile(&candidate);
        self.profile = candidate;
        Ok(effective)
    }

    /// Deterministic offline text-to-layout proposal (validated & preview-only; never auto-applied).
    pub fn propose_from_text(
        &self,
        prompt: &str,
        viewport: (u32, u32),
    ) -> Result<MorphLayoutProposal, ComposableError> {
        let lo = prompt.to_ascii_lowercase();
        if lo.trim().is_empty() {
            return Err(ComposableError::MalformedLayout("empty layout prompt"));
        }
        let hides = lo.contains("hide") || lo.contains("remove") || lo.contains("suppress");
        let renames = hides || lo.contains("relabel") || lo.contains("rename");
        if hides && (lo.contains("warning") || lo.contains("alert")) {
            return Err(protected_err(
                &self.contract,
                MorphControlProtection::MandatoryWarning,
            ));
        }
        if renames && (lo.contains("approval") || lo.contains("adr-0007") || lo.contains("confirm"))
        {
            return Err(protected_err(
                &self.contract,
                MorphControlProtection::Adr0007Approval,
            ));
        }
        if renames && (lo.contains("security") || lo.contains("badge") || lo.contains("indicator"))
        {
            return Err(protected_err(
                &self.contract,
                MorphControlProtection::SecurityIndicator,
            ));
        }

        let proposed_preset = if lo.contains("low vision") || lo.contains("low_vision") {
            MorphPreset::LowVision
        } else if lo.contains("older") || lo.contains("senior") {
            MorphPreset::OlderUser
        } else if lo.contains("child") || lo.contains("kid") {
            MorphPreset::ChildFriendly
        } else if lo.contains("small screen") || lo.contains("compact") {
            MorphPreset::SmallScreen
        } else if lo.contains("simple") || lo.contains("simplified") {
            MorphPreset::Simplified
        } else if lo.contains("professional") || lo.contains("expert") {
            MorphPreset::Professional
        } else {
            self.profile.preset
        };

        let mut edits = vec![MorphVisualEdit::SelectPreset(proposed_preset)];
        if lo.contains("large text") || lo.contains("bigger text") {
            edits.push(MorphVisualEdit::SetTextScalePct(200));
        }
        if lo.contains("high contrast") {
            edits.push(MorphVisualEdit::SetHighContrast(true));
        }
        if lo.contains("hide advanced") {
            for ctrl in &self.contract.controls {
                if ctrl.advanced && ctrl.protection == MorphControlProtection::Optional {
                    edits.push(MorphVisualEdit::SetControlVisible {
                        control_id: ctrl.id.clone(),
                        visible: false,
                    });
                }
            }
        }

        let mut candidate = self.profile.clone();
        for edit in &edits {
            apply_edit_to_profile(&self.contract, &mut candidate, edit.clone())?;
        }
        let preview = self.preview_profile(&candidate, viewport)?;
        Ok(MorphLayoutProposal {
            prompt: String::from(prompt),
            proposed_preset,
            proposed_edits: edits,
            candidate_profile: candidate,
            preview,
            deterministic_offline: true,
            preview_only: true,
        })
    }

    /// Commits a previously inspected [`MorphLayoutProposal`].
    pub fn apply_proposal(
        &mut self,
        proposal: &MorphLayoutProposal,
        viewport: (u32, u32),
    ) -> Result<MorphEffectiveLayout, ComposableError> {
        self.commit_profile(proposal.candidate_profile.clone(), viewport)
    }

    /// Handles the one-key reset chord (`Super+Alt+M`), restoring clean defaults immediately.
    pub fn handle_reset_shortcut(
        &mut self,
        shortcut: &str,
        viewport: (u32, u32),
    ) -> Result<MorphResetReport, ComposableError> {
        if !shortcut.trim().eq_ignore_ascii_case(MORPH_RESET_SHORTCUT) {
            return Err(ComposableError::InvalidShortcut(String::from(shortcut)));
        }
        self.reset_to_default(viewport)
    }

    /// Restores the app's default preset and clears all custom overrides while leaving documents intact.
    pub fn reset_to_default(
        &mut self,
        viewport: (u32, u32),
    ) -> Result<MorphResetReport, ComposableError> {
        let previous_preset = self.profile.preset;
        let cleared_overrides = self.profile.overrides.len();
        let clean = MorphUserProfile::default_for(&self.contract, self.default_preset);
        let effective = self.commit_profile(clean, viewport)?;
        Ok(MorphResetReport {
            shortcut_used: String::from(MORPH_RESET_SHORTCUT),
            previous_preset,
            restored_preset: self.default_preset,
            cleared_overrides,
            document_state_untouched: true,
            effective,
        })
    }

    /// Renders the currently committed profile for `viewport`.
    pub fn render_effective(
        &self,
        viewport: (u32, u32),
    ) -> Result<MorphEffectiveLayout, ComposableError> {
        materialize_layout(&self.contract, &self.profile, viewport)
    }

    /// Serializes the active profile with checksum and atomic commit sentinel.
    pub fn serialize_profile(&self) -> String {
        encode_morph_profile(&self.profile)
    }

    /// Reconciles stored overrides against an upgraded app [`MorphLayoutContract`] with safe fallback.
    pub fn reconcile_on_schema_upgrade(
        &mut self,
        new_contract: MorphLayoutContract,
        viewport: (u32, u32),
    ) -> Result<MorphUpgradeReport, ComposableError> {
        new_contract.validate()?;
        if new_contract.app_id != self.contract.app_id {
            return Err(ComposableError::InvalidContract("mismatched app_id"));
        }
        let from_version = self.contract.schema_version;
        let to_version = new_contract.schema_version;
        let mut missing_controls = Vec::new();
        let mut retained = Vec::new();
        for ov in &self.profile.overrides {
            match new_contract.control(&ov.control_id) {
                Some(spec)
                    if !(spec.protection.is_mandatory_protected()
                        && (ov.visible == Some(false) || ov.custom_label.is_some())) =>
                {
                    retained.push(ov.clone());
                }
                _ => missing_controls.push(ov.control_id.clone()),
            }
        }
        let safe_fallback_applied = !missing_controls.is_empty();
        self.contract = new_contract;
        self.profile.app_schema_version = to_version;
        self.profile.overrides = retained;
        let effective = materialize_layout(&self.contract, &self.profile, viewport)?;
        self.last_known_good_serialized = encode_morph_profile(&self.profile);
        Ok(MorphUpgradeReport {
            from_version,
            to_version,
            missing_controls,
            retained_overrides: self.profile.overrides.len(),
            safe_fallback_applied,
            mandatory_controls_intact: effective.mandatory_controls_intact,
        })
    }
}

fn protected_err(
    contract: &MorphLayoutContract,
    protection: MorphControlProtection,
) -> ComposableError {
    let id = contract
        .controls
        .iter()
        .find(|c| c.protection == protection)
        .map(|c| c.id.clone())
        .unwrap_or_else(|| String::from(protection.as_str()));
    ComposableError::MandatoryControlProtected {
        control_id: id,
        protection,
    }
}

fn apply_edit_to_profile(
    contract: &MorphLayoutContract,
    profile: &mut MorphUserProfile,
    edit: MorphVisualEdit,
) -> Result<(), ComposableError> {
    match edit {
        MorphVisualEdit::SelectPreset(preset) => {
            profile.preset = preset;
            profile.text_scale_pct = preset.default_text_scale_pct();
            profile.high_contrast = preset.high_contrast_default();
            profile.compact_resolution = preset.compact_default();
            Ok(())
        }
        MorphVisualEdit::SetTextScalePct(pct) => {
            if !(100..=250).contains(&pct) {
                return Err(ComposableError::MalformedLayout("text_scale_pct bounds"));
            }
            profile.text_scale_pct = pct;
            Ok(())
        }
        MorphVisualEdit::SetHighContrast(v) => {
            profile.high_contrast = v;
            Ok(())
        }
        MorphVisualEdit::SetCompactResolution(v) => {
            profile.compact_resolution = v;
            Ok(())
        }
        MorphVisualEdit::SetControlVisible {
            control_id,
            visible,
        } => {
            let spec = contract
                .control(&control_id)
                .ok_or_else(|| ComposableError::UnknownControl(control_id.clone()))?;
            if !visible && spec.protection.is_mandatory_protected() {
                return Err(ComposableError::MandatoryControlProtected {
                    control_id,
                    protection: spec.protection,
                });
            }
            if !visible && !spec.customizations.can_hide {
                return Err(ComposableError::UnsupportedCustomization {
                    control_id,
                    reason: "control cannot be hidden",
                });
            }
            upsert_override(profile, &control_id)?.visible = Some(visible);
            Ok(())
        }
        MorphVisualEdit::RelabelControl { control_id, label } => {
            let spec = contract
                .control(&control_id)
                .ok_or_else(|| ComposableError::UnknownControl(control_id.clone()))?;
            if spec.protection.is_mandatory_protected() {
                return Err(ComposableError::MandatoryControlProtected {
                    control_id,
                    protection: spec.protection,
                });
            }
            if !spec.customizations.can_relabel || label.trim().is_empty() || label.len() > 64 {
                return Err(ComposableError::UnsupportedCustomization {
                    control_id,
                    reason: "control relabel rejected",
                });
            }
            upsert_override(profile, &control_id)?.custom_label = Some(String::from(label.trim()));
            Ok(())
        }
        MorphVisualEdit::ReorderControl {
            control_id,
            reading_order,
        } => {
            let spec = contract
                .control(&control_id)
                .ok_or_else(|| ComposableError::UnknownControl(control_id.clone()))?;
            if !spec.customizations.can_reorder {
                return Err(ComposableError::UnsupportedCustomization {
                    control_id,
                    reason: "control reading order is locked",
                });
            }
            upsert_override(profile, &control_id)?.reading_order = Some(reading_order);
            Ok(())
        }
        MorphVisualEdit::SetPinnedCommon { control_id, pinned } => {
            let spec = contract
                .control(&control_id)
                .ok_or_else(|| ComposableError::UnknownControl(control_id.clone()))?;
            if matches!(spec.protection, MorphControlProtection::PinnedCommon(_)) && !pinned {
                return Err(ComposableError::UnsupportedCustomization {
                    control_id,
                    reason: "core pinned common actions cannot be unpinned",
                });
            }
            upsert_override(profile, &control_id)?.pinned_common = Some(pinned);
            Ok(())
        }
    }
}

fn upsert_override<'a>(
    profile: &'a mut MorphUserProfile,
    control_id: &str,
) -> Result<&'a mut MorphControlOverride, ComposableError> {
    if let Some(pos) = profile
        .overrides
        .iter()
        .position(|o| o.control_id == control_id)
    {
        return Ok(&mut profile.overrides[pos]);
    }
    if profile.overrides.len() >= MAX_MORPH_OVERRIDES {
        return Err(ComposableError::CapacityExceeded);
    }
    profile.overrides.push(MorphControlOverride {
        control_id: String::from(control_id),
        visible: None,
        custom_label: None,
        reading_order: None,
        pinned_common: None,
    });
    let last = profile.overrides.len() - 1;
    Ok(&mut profile.overrides[last])
}

pub(super) fn materialize_layout(
    contract: &MorphLayoutContract,
    profile: &MorphUserProfile,
    viewport: (u32, u32),
) -> Result<MorphEffectiveLayout, ComposableError> {
    contract.validate()?;
    if profile.schema != MORPH_SCHEMA
        || profile.app_id != contract.app_id
        || viewport.0 < 320
        || viewport.1 < 240
    {
        return Err(ComposableError::MalformedLayout("profile/viewport invalid"));
    }
    for ov in &profile.overrides {
        let spec = contract
            .control(&ov.control_id)
            .ok_or_else(|| ComposableError::UnknownControl(ov.control_id.clone()))?;
        if spec.protection.is_mandatory_protected()
            && (ov.visible == Some(false) || ov.custom_label.is_some())
        {
            return Err(ComposableError::MandatoryControlProtected {
                control_id: spec.id.clone(),
                protection: spec.protection,
            });
        }
        if !spec.customizations.can_hide && ov.visible == Some(false) {
            return Err(ComposableError::UnsupportedCustomization {
                control_id: spec.id.clone(),
                reason: "control cannot be hidden",
            });
        }
        if matches!(spec.protection, MorphControlProtection::PinnedCommon(_))
            && ov.pinned_common == Some(false)
        {
            return Err(ComposableError::UnsupportedCustomization {
                control_id: spec.id.clone(),
                reason: "core pinned common actions cannot be unpinned",
            });
        }
    }

    let eff_scale = profile
        .text_scale_pct
        .max(profile.preset.default_text_scale_pct());
    let high_contrast = profile.high_contrast || profile.preset.high_contrast_default();
    let contrast_x100: u16 = if high_contrast { 1_250 } else { 520 };
    let compact =
        profile.compact_resolution || profile.preset.compact_default() || viewport.0 <= 800;

    let mut rendered = Vec::with_capacity(contract.controls.len());
    for spec in &contract.controls {
        let ov = profile.overrides.iter().find(|o| o.control_id == spec.id);
        let default_visible = spec.protection.is_mandatory_protected()
            || matches!(spec.protection, MorphControlProtection::PinnedCommon(_))
            || !(profile.preset.hides_optional_advanced() && spec.advanced);
        let visible = ov.and_then(|o| o.visible).unwrap_or(default_visible);
        let label = ov
            .and_then(|o| o.custom_label.clone())
            .unwrap_or_else(|| spec.label.clone());
        let reading_order = ov
            .and_then(|o| o.reading_order)
            .unwrap_or(spec.reading_order);
        let pinned_common = matches!(spec.protection, MorphControlProtection::PinnedCommon(_))
            || ov.and_then(|o| o.pinned_common).unwrap_or(false);
        let text_px = (((u32::from(spec.min_text_px) * u32::from(eff_scale)) / 100) as u16)
            .max(profile.preset.min_text_px())
            .max(spec.min_text_px);
        let hit_h = spec
            .min_hit_px
            .max(profile.preset.min_hit_px())
            .max(text_px.saturating_add(16));
        let hit_w = if compact {
            (viewport.0.saturating_sub(24) / 2).clamp(u32::from(hit_h), 360)
        } else {
            (u32::from(hit_h) * 3).min(viewport.0.saturating_sub(32))
        };
        rendered.push(MorphRenderedControl {
            id: spec.id.clone(),
            label,
            sr_label: spec.sr_label.clone(),
            role: spec.role,
            command_id: spec.command_id.clone(),
            visible,
            pinned_common,
            protection: spec.protection,
            reading_order,
            hit_rect: Rect::new(0, 0, hit_w, u32::from(hit_h)),
            text_px,
            wcag_contrast_x100: contrast_x100,
        });
    }

    rendered.sort_by(|a, b| a.reading_order.cmp(&b.reading_order).then(a.id.cmp(&b.id)));
    let pad: u32 = if compact { 6 } else { 10 };
    let (mut x, mut y, mut row_h) = (pad, pad, 0u32);
    let mut tree = SemanticTree::for_window(
        format!("{} [{}]", contract.app_title, profile.preset.label()),
        Rect::new(0, 0, viewport.0, viewport.1),
    );
    let mut pinned_common_strip = Vec::new();
    let (mut min_hit, mut min_text, mut mandatory_intact) = (u16::MAX, u16::MAX, true);

    for ctrl in &mut rendered {
        if ctrl.protection.is_mandatory_protected() && !ctrl.visible {
            mandatory_intact = false;
        }
        if !ctrl.visible {
            continue;
        }
        if x.saturating_add(ctrl.hit_rect.w).saturating_add(pad) > viewport.0 && x > pad {
            x = pad;
            y = y.saturating_add(row_h).saturating_add(pad);
            row_h = 0;
        }
        ctrl.hit_rect.x = x as i32;
        ctrl.hit_rect.y = y as i32;
        x = x.saturating_add(ctrl.hit_rect.w).saturating_add(pad);
        row_h = row_h.max(ctrl.hit_rect.h);
        if ctrl.pinned_common {
            pinned_common_strip.push(ctrl.id.clone());
        }
        min_hit = min_hit.min(ctrl.hit_rect.h as u16);
        min_text = min_text.min(ctrl.text_px);

        let mut node = SemanticNode::new(0, ctrl.role, ctrl.sr_label.clone(), ctrl.hit_rect);
        node.text = ctrl.label.clone();
        node.value = ctrl.command_id.clone();
        node.actions.push(String::from("focus"));
        node.actions.push(String::from("click"));
        tree.add_node(tree.root, node);
    }

    Ok(MorphEffectiveLayout {
        schema: MORPH_SCHEMA,
        app_id: contract.app_id.clone(),
        preset: profile.preset,
        viewport,
        controls: rendered,
        pinned_common_strip,
        semantic_tree: tree,
        simplified_layout_is_not_access_control: SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL,
        mandatory_controls_intact: mandatory_intact,
        text_scale_pct: eff_scale,
        high_contrast,
        compact_resolution: compact,
        min_effective_hit_px: if min_hit == u16::MAX { 0 } else { min_hit },
        min_effective_text_px: if min_text == u16::MAX { 0 } else { min_text },
    })
}
