// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Boot-to-Rescue Accessibility Auditor, Zero-Bright-Flash Dark Startup
//! & Light-Sensitive Profile, and Local Semantic Screen Reader / Offline TTS Prototype (`#284`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0006`, `ADR-0007`):
//! - **Boot-to-Rescue Keyboard & Focus Continuity:** Audits focus order, roles, non-empty names,
//!   values, error announcements, keyboard reachability, and focus-trap freedom across all 6
//!   lifecycle surfaces (`Installer`, `Login`, `Desktop`, `TrustedPrompt`, `Settings`, `Rescue`).
//! - **Strict Private-Field & Secret Masking:** Password inputs, secret fields, `/vault` paths,
//!   and credential/token markers (`sk-`, `ghp_`, `Bearer `, `password=`, `SECRET:`) are ALWAYS
//!   masked (`"hidden input"` / `"[REDACTED]"`) and NEVER spoken or logged in `spoken_log`,
//!   `caption_log`, or compositor `screen_reader_log`.
//! - **Hardware-Only `ADR-0007` Confirmation Wall:** Offline voice, eye-tracking, and switch
//!   adapters dispatch strictly through the canonical semantic action API tagged
//!   `InputOrigin::Synthetic` and can NEVER confirm or bypass hardware-only Trusted System Prompts.
//! - **Honest Light-Sensitive Scope:** `MEDICAL_GUARANTEE_CLAIMED` is unconditionally `false`.
//!   [`FrameLuminanceGuard`] verifies software pixel luminance and guest framebuffer handoff while
//!   explicitly separating out-of-scope boundaries (`PhysicalBacklightHw`, `FirmwarePreHandoff`,
//!   `HdrPipeline`).
//! - **Clean Edition Compatible:** Compiles and runs identically under `--no-default-features`
//!   (0% AI, 100% offline local deterministic execution).

mod audit;
mod light_sensitive;
mod overlay_nav;
mod screen_reader;

use core::fmt;

use crate::compositor::UiError;

pub use audit::{
    AuditIssue, AuditIssueKind, BootToRescueAuditSummary, FocusAuditReport,
    audit_boot_to_rescue_surfaces, audit_surface_accessibility, build_trusted_prompt_semantic_tree,
};
pub use light_sensitive::{
    DisplayBoundaryEntry, FrameLuminanceGuard, FrameLuminanceSample, FrameTransitionStage,
    LightSensitiveProfile, LuminanceAuditReport, apply_color_filter, display_control_boundaries,
    relative_luminance_x1000, wcag_contrast_ratio_x100,
};
pub(crate) use overlay_nav::step_overlay_key;
pub use overlay_nav::{
    CONTROL_CENTER_FOCUS_IDS, OverlayKeyAction, control_center_item_sr_meta, cycle_overlay_index,
    plan_overlay_key_step, quick_drawer_focus_ids_for_tab, quick_drawer_item_sr_meta,
};
pub use screen_reader::{
    AssistiveActionRequest, AssistiveAdapterKind, AssistiveDispatchOutcome, AssistiveInputAdapter,
    LocalScreenReader, MASKED_INPUT_LABEL, OfflineCaptionLine, REDACTED_SECRET_LABEL, SpokenCue,
    SpokenPriority, contains_secret_or_vault_marker, is_error_semantic_node,
    is_private_semantic_node, mask_private_text, sanitize_screen_reader_fields,
};

/// Stable schema identifier for RusticOS Boot-to-Rescue Accessibility (`#284`).
pub const A11Y_BOOT_SCHEMA: &str = "rustic-a11y-boot-v1";
/// Stable schema identifier for persisted light-sensitive accessibility profiles (`#284`).
pub const LIGHT_SENSITIVE_PROFILE_SCHEMA: &str = "rustic-light-sensitive-v1";
/// Explicit non-medical scope guarantee: RusticOS never claims medical device certification.
pub const MEDICAL_GUARANTEE_CLAIMED: bool = false;
/// Minimum supported magnification percentage (`100%`).
pub const MIN_MAGNIFIER_PCT: u16 = 100;
/// Maximum supported magnification percentage (`300%`).
pub const MAX_MAGNIFIER_PCT: u16 = 300;
/// Minimum supported text scale percentage (`100%`).
pub const MIN_TEXT_SCALE_PCT: u16 = 100;
/// Maximum supported text scale percentage (`250%`).
pub const MAX_TEXT_SCALE_PCT: u16 = 250;
/// Maximum optional document dimming percentage (`80%`).
pub const MAX_DOCUMENT_DIMMING_PCT: u8 = 80;
/// Default light-sensitive mean frame luminance ceiling in thousandths (`220` = `22.0%`).
pub const DEFAULT_LIGHT_SENSITIVE_LUMINANCE_CEILING_X1000: u16 = 220;
/// Maximum spoken utterances retained in [`LocalScreenReader::spoken_log`].
pub const MAX_SPOKEN_LOG: usize = 128;
/// Maximum caption lines retained in [`LocalScreenReader::caption_log`].
pub const MAX_CAPTION_LOG: usize = 128;
/// Maximum transition samples retained in [`FrameLuminanceGuard`].
pub const MAX_LUMINANCE_SAMPLES: usize = 64;

/// Every boot-to-rescue lifecycle surface audited under `#284`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum A11ySurfaceKind {
    Installer = 0,
    Login = 1,
    Desktop = 2,
    TrustedPrompt = 3,
    Settings = 4,
    Rescue = 5,
}

impl A11ySurfaceKind {
    /// Complete ordered list of all 6 boot-to-rescue surfaces.
    pub const ALL: [Self; 6] = [
        Self::Installer,
        Self::Login,
        Self::Desktop,
        Self::TrustedPrompt,
        Self::Settings,
        Self::Rescue,
    ];

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Installer => "installer",
            Self::Login => "login",
            Self::Desktop => "desktop",
            Self::TrustedPrompt => "trusted_prompt",
            Self::Settings => "settings",
            Self::Rescue => "rescue",
        }
    }

    /// Human-readable surface title for spoken announcements and audit reports.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Installer => "Installer",
            Self::Login => "Login",
            Self::Desktop => "Desktop",
            Self::TrustedPrompt => "Trusted System Prompt",
            Self::Settings => "Settings",
            Self::Rescue => "Rescue",
        }
    }

    /// Returns `true` for early or recovery surfaces outside a normal logged-in desktop session.
    pub const fn is_pre_desktop_or_rescue(self) -> bool {
        matches!(self, Self::Installer | Self::Login | Self::Rescue)
    }

    /// Returns `true` when this surface requires `ADR-0007` hardware-only confirmation.
    pub const fn requires_hardware_confirmation(self) -> bool {
        matches!(self, Self::TrustedPrompt)
    }
}

/// Software color-vision filter applied for color-blindness assistance or grayscale viewing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ColorFilter {
    #[default]
    None = 0,
    Deuteranopia = 1,
    Protanopia = 2,
    Tritanopia = 3,
    Grayscale = 4,
}

impl ColorFilter {
    /// Complete ordered list of built-in color filters.
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Deuteranopia,
        Self::Protanopia,
        Self::Tritanopia,
        Self::Grayscale,
    ];

    /// Decodes a `u8` discriminant (`0..=4`).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Deuteranopia),
            2 => Some(Self::Protanopia),
            3 => Some(Self::Tritanopia),
            4 => Some(Self::Grayscale),
            _ => None,
        }
    }

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Deuteranopia => "deuteranopia",
            Self::Protanopia => "protanopia",
            Self::Tritanopia => "tritanopia",
            Self::Grayscale => "grayscale",
        }
    }

    /// Human-readable label for Settings UI and screen-reader announcements.
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Deuteranopia => "Deuteranopia",
            Self::Protanopia => "Protanopia",
            Self::Tritanopia => "Tritanopia",
            Self::Grayscale => "Grayscale",
        }
    }

    /// Parses a color filter name (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("off") {
            Some(Self::None)
        } else if s.eq_ignore_ascii_case("deuteranopia") {
            Some(Self::Deuteranopia)
        } else if s.eq_ignore_ascii_case("protanopia") {
            Some(Self::Protanopia)
        } else if s.eq_ignore_ascii_case("tritanopia") {
            Some(Self::Tritanopia)
        } else if s.eq_ignore_ascii_case("grayscale") || s.eq_ignore_ascii_case("greyscale") {
            Some(Self::Grayscale)
        } else {
            None
        }
    }
}

/// Explicit honesty boundary separating OS-controlled pixel luminance from firmware/hardware stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DisplayControlBoundary {
    PixelLuminanceAdjustment = 0,
    PhysicalBacklightHw = 1,
    FirmwarePreHandoff = 2,
    HdrPipeline = 3,
    GuestFramebuffer = 4,
}

impl DisplayControlBoundary {
    /// Complete ordered list of all 5 display luminance control boundaries.
    pub const ALL: [Self; 5] = [
        Self::PixelLuminanceAdjustment,
        Self::PhysicalBacklightHw,
        Self::FirmwarePreHandoff,
        Self::HdrPipeline,
        Self::GuestFramebuffer,
    ];

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PixelLuminanceAdjustment => "pixel_luminance_adjustment",
            Self::PhysicalBacklightHw => "physical_backlight_hw",
            Self::FirmwarePreHandoff => "firmware_pre_handoff",
            Self::HdrPipeline => "hdr_pipeline",
            Self::GuestFramebuffer => "guest_framebuffer",
        }
    }

    /// Returns `true` when RusticOS software directly controls this stage.
    pub const fn is_os_controlled(self) -> bool {
        matches!(
            self,
            Self::PixelLuminanceAdjustment | Self::GuestFramebuffer
        )
    }
}

/// Fail-closed validation and dispatch errors for `#284` accessibility operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum A11yBootError {
    InvalidMagnifierPct(u16),
    InvalidTextScalePct(u16),
    InvalidDocumentDimmingPct(u8),
    InvalidLuminanceCeiling(u16),
    MedicalGuaranteeUnsupported,
    InvalidProfileFormat(&'static str),
    AdapterDisabled,
    ReadOnlyAdapter,
    HardwareConfirmationRequired,
    UiActionFailed(UiError),
}

impl fmt::Display for A11yBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagnifierPct(v) => {
                write!(
                    f,
                    "magnifier_pct {v} out of range ({MIN_MAGNIFIER_PCT}..={MAX_MAGNIFIER_PCT})"
                )
            }
            Self::InvalidTextScalePct(v) => {
                write!(
                    f,
                    "text_scale_pct {v} out of range ({MIN_TEXT_SCALE_PCT}..={MAX_TEXT_SCALE_PCT})"
                )
            }
            Self::InvalidDocumentDimmingPct(v) => {
                write!(
                    f,
                    "document_dimming_pct {v} out of range (0..={MAX_DOCUMENT_DIMMING_PCT})"
                )
            }
            Self::InvalidLuminanceCeiling(v) => {
                write!(f, "max_frame_luminance_x1000 {v} out of range (50..=500)")
            }
            Self::MedicalGuaranteeUnsupported => f.write_str(
                "light-sensitive profile is a user preference with no medical guarantee",
            ),
            Self::InvalidProfileFormat(msg) => write!(f, "invalid light-sensitive profile: {msg}"),
            Self::AdapterDisabled => f.write_str("assistive input adapter is disabled"),
            Self::ReadOnlyAdapter => {
                f.write_str("caption adapter is output-only and cannot dispatch actions")
            }
            Self::HardwareConfirmationRequired => {
                f.write_str("ADR-0007 hardware input required for protected prompt confirmation")
            }
            Self::UiActionFailed(err) => write!(f, "UI semantic action dispatch failed: {err:?}"),
        }
    }
}

impl core::error::Error for A11yBootError {}
