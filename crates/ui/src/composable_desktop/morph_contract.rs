// SPDX-License-Identifier: Apache-2.0
//! Declarative Morph layout contract, 6 presentation presets, pinned common action strip
//! (`Save`, `Print`, `Share`), and profile types (`#297`, schema `"rustic-morph-v1"`).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::semantic::{Role, SemanticTree};
use crate::surface::Rect;

use super::{ComposableError, MAX_MORPH_CONTROLS, MORPH_SCHEMA, is_valid_ident};

/// Pinned common desktop actions kept consistent across applications and presets (`#297`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PinnedActionKind {
    Save,
    Print,
    Share,
}

impl PinnedActionKind {
    pub const ALL: [Self; 3] = [Self::Save, Self::Print, Self::Share];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Save => "save",
            Self::Print => "print",
            Self::Share => "share",
        }
    }

    pub const fn default_control_id(self) -> &'static str {
        match self {
            Self::Save => "action.save",
            Self::Print => "action.print",
            Self::Share => "action.share",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Save => "Save",
            Self::Print => "Print",
            Self::Share => "Share",
        }
    }
}

/// Security & accessibility protection class of a control declared in a [`MorphLayoutContract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MorphControlProtection {
    Optional,
    PinnedCommon(PinnedActionKind),
    MandatoryWarning,
    Adr0007Approval,
    SecurityIndicator,
}

impl MorphControlProtection {
    /// Returns `true` for mandatory warnings, `ADR-0007` approvals, and security indicators.
    pub const fn is_mandatory_protected(self) -> bool {
        matches!(
            self,
            Self::MandatoryWarning | Self::Adr0007Approval | Self::SecurityIndicator
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Optional => "optional",
            Self::PinnedCommon(PinnedActionKind::Save) => "pinned_common_save",
            Self::PinnedCommon(PinnedActionKind::Print) => "pinned_common_print",
            Self::PinnedCommon(PinnedActionKind::Share) => "pinned_common_share",
            Self::MandatoryWarning => "mandatory_warning",
            Self::Adr0007Approval => "adr0007_approval",
            Self::SecurityIndicator => "security_indicator",
        }
    }
}

/// Supported per-control customizations declared by the app contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MorphCustomizationMask {
    pub can_hide: bool,
    pub can_relabel: bool,
    pub can_reorder: bool,
    pub can_scale_text: bool,
    pub can_compact_group: bool,
}

impl MorphCustomizationMask {
    pub const fn optional_full() -> Self {
        Self {
            can_hide: true,
            can_relabel: true,
            can_reorder: true,
            can_scale_text: true,
            can_compact_group: true,
        }
    }

    pub const fn pinned_common() -> Self {
        Self {
            can_hide: false,
            can_relabel: true,
            can_reorder: true,
            can_scale_text: true,
            can_compact_group: false,
        }
    }

    pub const fn mandatory_locked() -> Self {
        Self {
            can_hide: false,
            can_relabel: false,
            can_reorder: false,
            can_scale_text: true,
            can_compact_group: false,
        }
    }
}

/// 6 reversible presentation presets supported by Morph (`#297`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MorphPreset {
    #[default]
    Professional = 0,
    Simplified = 1,
    SmallScreen = 2,
    ChildFriendly = 3,
    OlderUser = 4,
    LowVision = 5,
}

impl MorphPreset {
    pub const ALL: [Self; 6] = [
        Self::Professional,
        Self::Simplified,
        Self::SmallScreen,
        Self::ChildFriendly,
        Self::OlderUser,
        Self::LowVision,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Professional => "professional",
            Self::Simplified => "simplified",
            Self::SmallScreen => "small_screen",
            Self::ChildFriendly => "child_friendly",
            Self::OlderUser => "older_user",
            Self::LowVision => "low_vision",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "professional" | "pro" => Some(Self::Professional),
            "simplified" | "simple" => Some(Self::Simplified),
            "small_screen" | "smallscreen" | "compact" => Some(Self::SmallScreen),
            "child_friendly" | "child" => Some(Self::ChildFriendly),
            "older_user" | "older" | "senior" => Some(Self::OlderUser),
            "low_vision" | "lowvision" => Some(Self::LowVision),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Professional => "Professional",
            Self::Simplified => "Simplified",
            Self::SmallScreen => "Small Screen",
            Self::ChildFriendly => "Child Friendly",
            Self::OlderUser => "Older User",
            Self::LowVision => "Low Vision",
        }
    }

    pub const fn default_text_scale_pct(self) -> u16 {
        match self {
            Self::Professional | Self::SmallScreen => 100,
            Self::Simplified => 115,
            Self::ChildFriendly => 130,
            Self::OlderUser => 140,
            Self::LowVision => 180,
        }
    }

    pub const fn min_hit_px(self) -> u16 {
        match self {
            Self::Professional => 32,
            Self::SmallScreen => 36,
            Self::Simplified => 40,
            Self::ChildFriendly => 48,
            Self::OlderUser => 52,
            Self::LowVision => 56,
        }
    }

    pub const fn min_text_px(self) -> u16 {
        match self {
            Self::Professional | Self::SmallScreen => 14,
            Self::Simplified => 16,
            Self::ChildFriendly => 18,
            Self::OlderUser => 20,
            Self::LowVision => 24,
        }
    }

    pub const fn high_contrast_default(self) -> bool {
        matches!(self, Self::LowVision)
    }

    pub const fn compact_default(self) -> bool {
        matches!(self, Self::SmallScreen)
    }

    pub const fn hides_optional_advanced(self) -> bool {
        matches!(
            self,
            Self::Simplified | Self::ChildFriendly | Self::OlderUser
        )
    }

    /// Always `false`: presentation presets NEVER enforce or bypass `ADR-0002` access control.
    pub const fn is_access_control(self) -> bool {
        false
    }
}

/// Declarative specification of one control in a [`MorphLayoutContract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphControlSpec {
    pub id: String,
    pub label: String,
    pub sr_label: String,
    pub role: Role,
    pub command_id: String,
    pub reading_order: u16,
    pub min_hit_px: u16,
    pub min_text_px: u16,
    pub protection: MorphControlProtection,
    pub advanced: bool,
    pub customizations: MorphCustomizationMask,
}

impl MorphControlSpec {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: &str,
        label: &str,
        sr_label: &str,
        role: Role,
        command_id: &str,
        reading_order: u16,
        min_hit_px: u16,
        min_text_px: u16,
        protection: MorphControlProtection,
        advanced: bool,
    ) -> Self {
        let customizations = match protection {
            MorphControlProtection::Optional => MorphCustomizationMask::optional_full(),
            MorphControlProtection::PinnedCommon(_) => MorphCustomizationMask::pinned_common(),
            MorphControlProtection::MandatoryWarning
            | MorphControlProtection::Adr0007Approval
            | MorphControlProtection::SecurityIndicator => {
                MorphCustomizationMask::mandatory_locked()
            }
        };
        Self {
            id: String::from(id),
            label: String::from(label),
            sr_label: String::from(sr_label),
            role,
            command_id: String::from(command_id),
            reading_order,
            min_hit_px,
            min_text_px,
            protection,
            advanced,
            customizations,
        }
    }
}

/// Declarative layout contract exported by an application (`"rustic-morph-v1"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphLayoutContract {
    pub schema: &'static str,
    pub app_id: String,
    pub app_title: String,
    pub schema_version: u32,
    pub controls: Vec<MorphControlSpec>,
}

impl MorphLayoutContract {
    pub fn validate(&self) -> Result<(), ComposableError> {
        if !is_valid_ident(&self.app_id)
            || self.app_title.trim().is_empty()
            || self.schema_version == 0
            || self.controls.is_empty()
            || self.controls.len() > MAX_MORPH_CONTROLS
        {
            return Err(ComposableError::InvalidContract("invalid contract header"));
        }
        let mut seen = BTreeSet::new();
        let mut flags = [false; 6];
        for c in &self.controls {
            if !is_valid_ident(&c.id) {
                return Err(ComposableError::InvalidControlId(c.id.clone()));
            }
            if !seen.insert(c.id.as_str()) {
                return Err(ComposableError::InvalidContract("duplicate control id"));
            }
            if c.label.trim().is_empty()
                || c.sr_label.trim().is_empty()
                || !is_valid_ident(&c.command_id)
                || c.min_hit_px < 24
                || c.min_text_px < 10
            {
                return Err(ComposableError::InvalidContract("invalid control bounds"));
            }
            if c.protection.is_mandatory_protected()
                && (c.customizations.can_hide || c.customizations.can_relabel)
            {
                return Err(ComposableError::MandatoryControlProtected {
                    control_id: c.id.clone(),
                    protection: c.protection,
                });
            }
            match c.protection {
                MorphControlProtection::PinnedCommon(PinnedActionKind::Save) => flags[0] = true,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Print) => flags[1] = true,
                MorphControlProtection::PinnedCommon(PinnedActionKind::Share) => flags[2] = true,
                MorphControlProtection::MandatoryWarning => flags[3] = true,
                MorphControlProtection::Adr0007Approval => flags[4] = true,
                MorphControlProtection::SecurityIndicator => flags[5] = true,
                MorphControlProtection::Optional => {}
            }
        }
        if !flags[..3].iter().all(|&b| b) {
            return Err(ComposableError::InvalidContract("missing Save/Print/Share"));
        }
        if !flags[3..].iter().all(|&b| b) {
            return Err(ComposableError::InvalidContract(
                "missing mandatory warning, ADR-0007 approval, or security indicator",
            ));
        }
        Ok(())
    }

    pub fn control(&self, id: &str) -> Option<&MorphControlSpec> {
        self.controls.iter().find(|c| c.id == id)
    }
}

/// Per-control user customization layered atop a [`MorphPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphControlOverride {
    pub control_id: String,
    pub visible: Option<bool>,
    pub custom_label: Option<String>,
    pub reading_order: Option<u16>,
    pub pinned_common: Option<bool>,
}

/// Persistable per-user Morph layout profile (`"rustic-morph-v1"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphUserProfile {
    pub schema: String,
    pub app_id: String,
    pub app_schema_version: u32,
    pub preset: MorphPreset,
    pub text_scale_pct: u16,
    pub high_contrast: bool,
    pub compact_resolution: bool,
    pub overrides: Vec<MorphControlOverride>,
}

impl MorphUserProfile {
    pub fn default_for(contract: &MorphLayoutContract, preset: MorphPreset) -> Self {
        Self {
            schema: String::from(MORPH_SCHEMA),
            app_id: contract.app_id.clone(),
            app_schema_version: contract.schema_version,
            preset,
            text_scale_pct: preset.default_text_scale_pct(),
            high_contrast: preset.high_contrast_default(),
            compact_resolution: preset.compact_default(),
            overrides: Vec::new(),
        }
    }
}

/// Visual layout editor action applied either directly or via preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MorphVisualEdit {
    SelectPreset(MorphPreset),
    SetControlVisible {
        control_id: String,
        visible: bool,
    },
    RelabelControl {
        control_id: String,
        label: String,
    },
    ReorderControl {
        control_id: String,
        reading_order: u16,
    },
    SetPinnedCommon {
        control_id: String,
        pinned: bool,
    },
    SetTextScalePct(u16),
    SetHighContrast(bool),
    SetCompactResolution(bool),
}

/// Materialized control geometry, accessibility metadata, and visibility in an effective layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphRenderedControl {
    pub id: String,
    pub label: String,
    pub sr_label: String,
    pub role: Role,
    pub command_id: String,
    pub visible: bool,
    pub pinned_common: bool,
    pub protection: MorphControlProtection,
    pub reading_order: u16,
    pub hit_rect: Rect,
    pub text_px: u16,
    pub wcag_contrast_x100: u16,
}

/// Fully validated effective layout derived from a contract, profile, and viewport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MorphEffectiveLayout {
    pub schema: &'static str,
    pub app_id: String,
    pub preset: MorphPreset,
    pub viewport: (u32, u32),
    pub controls: Vec<MorphRenderedControl>,
    pub pinned_common_strip: Vec<String>,
    pub semantic_tree: SemanticTree,
    pub simplified_layout_is_not_access_control: bool,
    pub mandatory_controls_intact: bool,
    pub text_scale_pct: u16,
    pub high_contrast: bool,
    pub compact_resolution: bool,
    pub min_effective_hit_px: u16,
    pub min_effective_text_px: u16,
}
