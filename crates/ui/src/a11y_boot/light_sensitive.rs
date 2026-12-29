// SPDX-License-Identifier: Apache-2.0
//! Zero-bright-flash dark startup, persistent light-sensitive accessibility profile, software
//! color-vision filters, honest display-control boundaries, and [`FrameLuminanceGuard`] (`#284`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::compositor::{A11yConfig, DARK_BOOT_SAFE_BG, Desktop, HC_DESKTOP_BG, ThemeMode};
use crate::surface::Surface;

use super::{
    A11yBootError, ColorFilter, DEFAULT_LIGHT_SENSITIVE_LUMINANCE_CEILING_X1000,
    DisplayControlBoundary, LIGHT_SENSITIVE_PROFILE_SCHEMA, MAX_DOCUMENT_DIMMING_PCT,
    MAX_LUMINANCE_SAMPLES, MAX_MAGNIFIER_PCT, MAX_TEXT_SCALE_PCT, MEDICAL_GUARANTEE_CLAIMED,
    MIN_MAGNIFIER_PCT, MIN_TEXT_SCALE_PCT,
};

/// Bright-pixel threshold (`700/1000` luma) used by [`FrameLuminanceGuard`] to catch flash regions.
const BRIGHT_PIXEL_LUMA_X1000: u16 = 700;
/// Maximum percentage of bright pixels permitted in a dark-safe frame (`15%`).
const DEFAULT_MAX_BRIGHT_AREA_PCT: u8 = 15;
/// Maximum sudden upward luminance jump (`+180/1000`) when `controlled_transitions` is enabled.
const DEFAULT_MAX_TRANSITION_DELTA_X1000: u16 = 180;

/// Piecewise-linear sRGB channel (`0..=255`, step 16 -> 17 points) to WCAG 2.1 linear light (`0..=10_000`).
const SRGB_LINEAR_LUT_17: [u32; 17] = [
    0, 52, 144, 284, 513, 823, 1221, 1714, 2307, 3005, 3813, 4735, 5776, 6939, 8228, 9647, 10000,
];

/// Honest boundary entry describing what RusticOS software controls vs hardware/firmware stages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayBoundaryEntry {
    pub boundary: DisplayControlBoundary,
    pub os_controlled: bool,
    pub verified_in_host_tests: bool,
    pub summary: &'static str,
}

/// Returns the complete 5-entry display-control boundary disclosure for light-sensitive mode.
pub const fn display_control_boundaries() -> [DisplayBoundaryEntry; 5] {
    [
        DisplayBoundaryEntry {
            boundary: DisplayControlBoundary::PixelLuminanceAdjustment,
            os_controlled: true,
            verified_in_host_tests: true,
            summary: "Compositor pixel luminance ceiling, dark theme, and document dimming controlled by RusticOS.",
        },
        DisplayBoundaryEntry {
            boundary: DisplayControlBoundary::PhysicalBacklightHw,
            os_controlled: false,
            verified_in_host_tests: false,
            summary: "Physical panel backlight PWM/nits depends on platform driver/EC and is not controlled by software luminance guards.",
        },
        DisplayBoundaryEntry {
            boundary: DisplayControlBoundary::FirmwarePreHandoff,
            os_controlled: false,
            verified_in_host_tests: false,
            summary: "UEFI/BIOS splash and pre-ExitBootServices firmware frames occur before OS handoff.",
        },
        DisplayBoundaryEntry {
            boundary: DisplayControlBoundary::HdrPipeline,
            os_controlled: false,
            verified_in_host_tests: false,
            summary: "HDR tone-mapping and external monitor OSD brightness overrides are outside SDR compositor control.",
        },
        DisplayBoundaryEntry {
            boundary: DisplayControlBoundary::GuestFramebuffer,
            os_controlled: true,
            verified_in_host_tests: true,
            summary: "OS-handoff framebuffer scanout initializes dark once the RusticOS compositor takes ownership.",
        },
    ]
}

/// Persistent user accessibility profile for light-sensitive and low-vision dark startup (`#284`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LightSensitiveProfile {
    pub enabled: bool,
    pub early_dark_startup: bool,
    pub high_contrast_aaa: bool,
    pub magnifier_pct: u16,
    pub text_scale_pct: u16,
    pub color_filter: ColorFilter,
    pub simplified_reading: bool,
    pub reduced_motion: bool,
    pub controlled_transitions: bool,
    pub document_dimming_pct: u8,
    pub max_frame_luminance_x1000: u16,
    pub medical_guarantee_claimed: bool,
}

impl Default for LightSensitiveProfile {
    fn default() -> Self {
        Self {
            enabled: false,
            early_dark_startup: true,
            high_contrast_aaa: false,
            magnifier_pct: 100,
            text_scale_pct: 100,
            color_filter: ColorFilter::None,
            simplified_reading: false,
            reduced_motion: false,
            controlled_transitions: false,
            document_dimming_pct: 0,
            max_frame_luminance_x1000: DEFAULT_LIGHT_SENSITIVE_LUMINANCE_CEILING_X1000,
            medical_guarantee_claimed: MEDICAL_GUARANTEE_CLAIMED,
        }
    }
}

impl LightSensitiveProfile {
    /// Returns a persistent zero-bright-flash dark startup profile for light-sensitive users.
    pub const fn dark_safe_preset() -> Self {
        Self {
            enabled: true,
            early_dark_startup: true,
            high_contrast_aaa: false,
            magnifier_pct: 100,
            text_scale_pct: 125,
            color_filter: ColorFilter::None,
            simplified_reading: true,
            reduced_motion: true,
            controlled_transitions: true,
            document_dimming_pct: 65,
            max_frame_luminance_x1000: DEFAULT_LIGHT_SENSITIVE_LUMINANCE_CEILING_X1000,
            medical_guarantee_claimed: MEDICAL_GUARANTEE_CLAIMED,
        }
    }

    /// Returns a WCAG AAA high-contrast low-vision dark profile (`200%` text & magnifier).
    pub const fn high_contrast_low_vision_preset() -> Self {
        Self {
            enabled: true,
            early_dark_startup: true,
            high_contrast_aaa: true,
            magnifier_pct: 200,
            text_scale_pct: 200,
            color_filter: ColorFilter::None,
            simplified_reading: true,
            reduced_motion: true,
            controlled_transitions: true,
            document_dimming_pct: 70,
            max_frame_luminance_x1000: DEFAULT_LIGHT_SENSITIVE_LUMINANCE_CEILING_X1000,
            medical_guarantee_claimed: MEDICAL_GUARANTEE_CLAIMED,
        }
    }

    /// Validates all numeric bounds and enforces `medical_guarantee_claimed == false`.
    pub const fn validate(&self) -> Result<(), A11yBootError> {
        if self.magnifier_pct < MIN_MAGNIFIER_PCT || self.magnifier_pct > MAX_MAGNIFIER_PCT {
            return Err(A11yBootError::InvalidMagnifierPct(self.magnifier_pct));
        }
        if self.text_scale_pct < MIN_TEXT_SCALE_PCT || self.text_scale_pct > MAX_TEXT_SCALE_PCT {
            return Err(A11yBootError::InvalidTextScalePct(self.text_scale_pct));
        }
        if self.document_dimming_pct > MAX_DOCUMENT_DIMMING_PCT {
            return Err(A11yBootError::InvalidDocumentDimmingPct(
                self.document_dimming_pct,
            ));
        }
        if self.max_frame_luminance_x1000 < 50 || self.max_frame_luminance_x1000 > 500 {
            return Err(A11yBootError::InvalidLuminanceCeiling(
                self.max_frame_luminance_x1000,
            ));
        }
        if self.medical_guarantee_claimed {
            return Err(A11yBootError::MedicalGuaranteeUnsupported);
        }
        Ok(())
    }

    /// Returns the explicit 5-stage display-control boundary disclosure.
    pub const fn boundaries(&self) -> [DisplayBoundaryEntry; 5] {
        display_control_boundaries()
    }

    /// Returns the dark boot-safe background color for early OS-handoff surfaces.
    pub const fn safe_startup_bg(&self) -> Color {
        if self.high_contrast_aaa {
            HC_DESKTOP_BG
        } else {
            DARK_BOOT_SAFE_BG
        }
    }

    /// Applies optional document dimming and the configured [`ColorFilter`] to a document surface color.
    pub const fn transform_document_color(&self, color: Color) -> Color {
        let dimmed = if self.enabled && self.document_dimming_pct > 0 {
            let amt = ((self.document_dimming_pct as u32) * 255) / 100;
            color.darken(if amt > 255 { 255 } else { amt as u8 })
        } else {
            color
        };
        apply_color_filter(dimmed, self.color_filter)
    }

    /// Converts this profile into a compositor [`A11yConfig`].
    pub const fn to_a11y_config(&self, screen_reader: bool) -> A11yConfig {
        A11yConfig {
            high_contrast: self.high_contrast_aaa,
            magnifier_pct: self.magnifier_pct,
            screen_reader,
            focus_ring: true,
            light_sensitive_mode: self.enabled,
            color_filter: self.color_filter,
        }
    }

    /// Maps `text_scale_pct` (`100..=250`) to the nearest supported compositor HiDPI scale (`100`/`150`/`200`).
    pub const fn compositor_scale_pct(&self) -> u16 {
        if self.text_scale_pct >= 175 {
            200
        } else if self.text_scale_pct >= 125 {
            150
        } else {
            100
        }
    }

    /// Applies this validated profile directly onto a live [`Desktop`] compositor.
    pub fn apply_to_desktop(
        &self,
        desktop: &mut Desktop,
        screen_reader: bool,
    ) -> Result<(), A11yBootError> {
        self.validate()?;
        if self.enabled || self.early_dark_startup {
            desktop.set_theme(ThemeMode::Dark);
        }
        desktop.set_a11y_config(self.to_a11y_config(screen_reader));
        desktop.set_reduced_motion(self.reduced_motion);
        let _ = desktop.set_scale_pct(self.compositor_scale_pct());
        Ok(())
    }

    /// Serializes this profile into a deterministic zero-serde `key=value` text record.
    pub fn encode_config(&self) -> String {
        format!(
            "schema={}\nenabled={}\nearly_dark_startup={}\nhigh_contrast_aaa={}\nmagnifier_pct={}\ntext_scale_pct={}\ncolor_filter={}\nsimplified_reading={}\nreduced_motion={}\ncontrolled_transitions={}\ndocument_dimming_pct={}\nmax_frame_luminance_x1000={}\nmedical_guarantee_claimed={}\n",
            LIGHT_SENSITIVE_PROFILE_SCHEMA,
            self.enabled,
            self.early_dark_startup,
            self.high_contrast_aaa,
            self.magnifier_pct,
            self.text_scale_pct,
            self.color_filter.as_str(),
            self.simplified_reading,
            self.reduced_motion,
            self.controlled_transitions,
            self.document_dimming_pct,
            self.max_frame_luminance_x1000,
            self.medical_guarantee_claimed,
        )
    }

    /// Parses and validates a persisted `key=value` profile record (fail-closed on unknown keys or
    /// `medical_guarantee_claimed=true`).
    pub fn parse_config(raw: &str) -> Result<Self, A11yBootError> {
        let mut prof = Self::default();
        let mut saw_schema = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(A11yBootError::InvalidProfileFormat("missing '='"));
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "schema" => {
                    if v != LIGHT_SENSITIVE_PROFILE_SCHEMA {
                        return Err(A11yBootError::InvalidProfileFormat("unknown schema"));
                    }
                    saw_schema = true;
                }
                "enabled" => prof.enabled = parse_bool(v)?,
                "early_dark_startup" => prof.early_dark_startup = parse_bool(v)?,
                "high_contrast_aaa" => prof.high_contrast_aaa = parse_bool(v)?,
                "magnifier_pct" => {
                    prof.magnifier_pct = v
                        .parse()
                        .map_err(|_| A11yBootError::InvalidProfileFormat("bad magnifier_pct"))?;
                }
                "text_scale_pct" => {
                    prof.text_scale_pct = v
                        .parse()
                        .map_err(|_| A11yBootError::InvalidProfileFormat("bad text_scale_pct"))?;
                }
                "color_filter" => {
                    prof.color_filter = ColorFilter::parse(v)
                        .ok_or(A11yBootError::InvalidProfileFormat("bad color_filter"))?;
                }
                "simplified_reading" => prof.simplified_reading = parse_bool(v)?,
                "reduced_motion" => prof.reduced_motion = parse_bool(v)?,
                "controlled_transitions" => prof.controlled_transitions = parse_bool(v)?,
                "document_dimming_pct" => {
                    prof.document_dimming_pct = v.parse().map_err(|_| {
                        A11yBootError::InvalidProfileFormat("bad document_dimming_pct")
                    })?;
                }
                "max_frame_luminance_x1000" => {
                    prof.max_frame_luminance_x1000 = v.parse().map_err(|_| {
                        A11yBootError::InvalidProfileFormat("bad max_frame_luminance_x1000")
                    })?;
                }
                "medical_guarantee_claimed" => {
                    prof.medical_guarantee_claimed = parse_bool(v)?;
                }
                _ => return Err(A11yBootError::InvalidProfileFormat("unknown key")),
            }
        }
        if !saw_schema {
            return Err(A11yBootError::InvalidProfileFormat("missing schema"));
        }
        prof.validate()?;
        Ok(prof)
    }
}

/// Lifecycle transition stages monitored for zero-bright-flash compliance (`#284`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FrameTransitionStage {
    OsHandoff = 0,
    Login = 1,
    Desktop = 2,
    ThemeChange = 3,
    Wake = 4,
    CrashRecovery = 5,
}

impl FrameTransitionStage {
    /// All 6 lifecycle frame stages verified for zero bright fallback frames.
    pub const ALL: [Self; 6] = [
        Self::OsHandoff,
        Self::Login,
        Self::Desktop,
        Self::ThemeChange,
        Self::Wake,
        Self::CrashRecovery,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsHandoff => "os_handoff",
            Self::Login => "login",
            Self::Desktop => "desktop",
            Self::ThemeChange => "theme_change",
            Self::Wake => "wake",
            Self::CrashRecovery => "crash_recovery",
        }
    }
}

/// Captured pixel luminance metrics for a single transition frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameLuminanceSample {
    pub seq: u64,
    pub stage: FrameTransitionStage,
    pub mean_luminance_x1000: u16,
    pub p95_luminance_x1000: u16,
    pub peak_luminance_x1000: u16,
    pub bright_area_pct: u8,
    pub delta_mean_x1000: i32,
    pub is_bright_flash: bool,
    pub violation_reason: Option<&'static str>,
}

/// Aggregated luminance transition report emitted by [`FrameLuminanceGuard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LuminanceAuditReport {
    pub ceiling_mean_x1000: u16,
    pub total_frames: usize,
    pub bright_flash_frames: usize,
    pub max_observed_mean_x1000: u16,
    pub covered_stages: Vec<FrameTransitionStage>,
    pub missing_stages: Vec<FrameTransitionStage>,
    pub samples: Vec<FrameLuminanceSample>,
    pub medical_guarantee_claimed: bool,
    pub boundaries: [DisplayBoundaryEntry; 5],
}

impl LuminanceAuditReport {
    /// Returns `true` iff all 6 stages were observed with `bright_flash_frames == 0`.
    pub fn passed(&self) -> bool {
        !self.samples.is_empty() && self.bright_flash_frames == 0 && self.missing_stages.is_empty()
    }
}

/// Captures frame luminance across `OsHandoff -> Login -> Desktop -> ThemeChange -> Wake ->
/// CrashRecovery` and flags any unexpected bright fallback flash frame.
#[derive(Clone, Debug)]
pub struct FrameLuminanceGuard {
    ceiling_mean_x1000: u16,
    max_bright_area_pct: u8,
    controlled_transitions: bool,
    max_step_delta_x1000: u16,
    next_seq: u64,
    last_mean_x1000: Option<u16>,
    samples: Vec<FrameLuminanceSample>,
}

impl FrameLuminanceGuard {
    /// Creates a guard calibrated to `profile`.
    pub const fn from_profile(profile: &LightSensitiveProfile) -> Self {
        Self {
            ceiling_mean_x1000: profile.max_frame_luminance_x1000,
            max_bright_area_pct: DEFAULT_MAX_BRIGHT_AREA_PCT,
            controlled_transitions: profile.controlled_transitions,
            max_step_delta_x1000: DEFAULT_MAX_TRANSITION_DELTA_X1000,
            next_seq: 1,
            last_mean_x1000: None,
            samples: Vec::new(),
        }
    }

    /// Analyzes every pixel of `surface` via a 256-bin histogram and records a transition sample.
    pub fn capture_surface(
        &mut self,
        stage: FrameTransitionStage,
        surface: &Surface,
    ) -> FrameLuminanceSample {
        let pixels = surface.pixels();
        if pixels.is_empty() {
            return self.record_metrics(stage, 0, 0, 0, 0);
        }
        let mut hist = [0u32; 256];
        let mut sum_luma = 0u64;
        let mut bright_count = 0u64;
        let mut peak = 0u16;
        for &argb in pixels {
            let c = Color::from_argb_u32(argb);
            let luma = relative_luminance_x1000(c);
            sum_luma += u64::from(luma);
            if luma >= BRIGHT_PIXEL_LUMA_X1000 {
                bright_count += 1;
            }
            if luma > peak {
                peak = luma;
            }
            let bin = ((u32::from(luma) * 255) / 1000).min(255) as usize;
            hist[bin] = hist[bin].saturating_add(1);
        }
        let total = pixels.len() as u64;
        let mean = (sum_luma / total).min(1000) as u16;
        let bright_pct = ((bright_count * 100) / total).min(100) as u8;
        let p95_target = ((total * 95) / 100).max(1);
        let mut accum = 0u64;
        let mut p95 = peak;
        for (bin, &count) in hist.iter().enumerate() {
            accum += u64::from(count);
            if accum >= p95_target {
                p95 = ((bin as u32 * 1000) / 255).min(1000) as u16;
                break;
            }
        }
        self.record_metrics(stage, mean, p95, peak, bright_pct)
    }

    /// Records a solid full-frame surface fill (e.g., OS-handoff framebuffer clear or fallback screen).
    pub fn capture_solid_frame(
        &mut self,
        stage: FrameTransitionStage,
        color: Color,
    ) -> FrameLuminanceSample {
        let luma = relative_luminance_x1000(color);
        let bright_pct = if luma >= BRIGHT_PIXEL_LUMA_X1000 {
            100
        } else {
            0
        };
        self.record_metrics(stage, luma, luma, luma, bright_pct)
    }

    pub fn samples(&self) -> &[FrameLuminanceSample] {
        &self.samples
    }

    pub fn bright_flash_frames(&self) -> usize {
        self.samples.iter().filter(|s| s.is_bright_flash).count()
    }

    /// Emits a structured [`LuminanceAuditReport`] covering all observed stages and boundaries.
    pub fn report(&self) -> LuminanceAuditReport {
        let mut seen = BTreeSet::new();
        let mut max_observed = 0u16;
        let mut flashes = 0usize;
        for s in &self.samples {
            seen.insert(s.stage);
            max_observed = max_observed.max(s.mean_luminance_x1000);
            if s.is_bright_flash {
                flashes += 1;
            }
        }
        let covered_stages: Vec<FrameTransitionStage> = seen.iter().copied().collect();
        let missing_stages: Vec<FrameTransitionStage> = FrameTransitionStage::ALL
            .into_iter()
            .filter(|st| !seen.contains(st))
            .collect();
        LuminanceAuditReport {
            ceiling_mean_x1000: self.ceiling_mean_x1000,
            total_frames: self.samples.len(),
            bright_flash_frames: flashes,
            max_observed_mean_x1000: max_observed,
            covered_stages,
            missing_stages,
            samples: self.samples.clone(),
            medical_guarantee_claimed: MEDICAL_GUARANTEE_CLAIMED,
            boundaries: display_control_boundaries(),
        }
    }

    fn record_metrics(
        &mut self,
        stage: FrameTransitionStage,
        mean: u16,
        p95: u16,
        peak: u16,
        bright_pct: u8,
    ) -> FrameLuminanceSample {
        let delta = match self.last_mean_x1000 {
            Some(prev) => i32::from(mean) - i32::from(prev),
            None => 0,
        };
        self.last_mean_x1000 = Some(mean);

        let violation_reason = if mean > self.ceiling_mean_x1000 {
            Some("mean_luminance_exceeded_ceiling")
        } else if bright_pct > self.max_bright_area_pct {
            Some("bright_area_exceeded_ceiling")
        } else if self.controlled_transitions && delta > i32::from(self.max_step_delta_x1000) {
            Some("abrupt_luminance_spike")
        } else {
            None
        };

        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        let sample = FrameLuminanceSample {
            seq,
            stage,
            mean_luminance_x1000: mean,
            p95_luminance_x1000: p95,
            peak_luminance_x1000: peak,
            bright_area_pct: bright_pct,
            delta_mean_x1000: delta,
            is_bright_flash: violation_reason.is_some(),
            violation_reason,
        };
        if self.samples.len() >= MAX_LUMINANCE_SAMPLES {
            self.samples.remove(0);
        }
        self.samples.push(sample);
        sample
    }
}

/// Computes Rec.709 integer perceptual luma in `0..=1000` (`0` = black, `1000` = white).
pub const fn relative_luminance_x1000(color: Color) -> u16 {
    let raw =
        (2126 * (color.r as u32) + 7152 * (color.g as u32) + 722 * (color.b as u32) + 1275) / 2550;
    if raw > 1000 { 1000 } else { raw as u16 }
}

/// Computes an integer WCAG 2.1 contrast ratio scaled by `100` (e.g., `700` = `7.00:1` AAA).
pub const fn wcag_contrast_ratio_x100(fg: Color, bg: Color) -> u32 {
    let l1 = wcag_relative_luminance_10000(fg);
    let l2 = wcag_relative_luminance_10000(bg);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    ((hi + 500) * 100) / (lo + 500)
}

/// Applies a pure integer software [`ColorFilter`] to `color`, preserving alpha.
pub const fn apply_color_filter(color: Color, filter: ColorFilter) -> Color {
    let (r, g, b) = (color.r as u32, color.g as u32, color.b as u32);
    match filter {
        ColorFilter::None => color,
        ColorFilter::Grayscale => {
            let y = ((2126 * r + 7152 * g + 722 * b + 5000) / 10_000) as u8;
            Color::rgba(y, y, y, color.a)
        }
        ColorFilter::Deuteranopia => Color::rgba(
            clamp_u8((625 * r + 375 * g + 500) / 1000),
            clamp_u8((700 * r + 300 * g + 500) / 1000),
            clamp_u8((300 * g + 700 * b + 500) / 1000),
            color.a,
        ),
        ColorFilter::Protanopia => Color::rgba(
            clamp_u8((567 * r + 433 * g + 500) / 1000),
            clamp_u8((558 * r + 442 * g + 500) / 1000),
            clamp_u8((242 * g + 758 * b + 500) / 1000),
            color.a,
        ),
        ColorFilter::Tritanopia => Color::rgba(
            clamp_u8((950 * r + 50 * g + 500) / 1000),
            clamp_u8((433 * g + 567 * b + 500) / 1000),
            clamp_u8((475 * g + 525 * b + 500) / 1000),
            color.a,
        ),
    }
}

const fn clamp_u8(v: u32) -> u8 {
    if v > 255 { 255 } else { v as u8 }
}

const fn srgb_channel_linear_10000(c: u8) -> u32 {
    let idx = (c >> 4) as usize;
    let rem = (c & 0x0F) as u32;
    let lo = SRGB_LINEAR_LUT_17[idx];
    let hi = SRGB_LINEAR_LUT_17[idx + 1];
    lo + ((hi - lo) * rem) / 16
}

const fn wcag_relative_luminance_10000(c: Color) -> u32 {
    let r = srgb_channel_linear_10000(c.r);
    let g = srgb_channel_linear_10000(c.g);
    let b = srgb_channel_linear_10000(c.b);
    (2126 * r + 7152 * g + 722 * b + 5000) / 10_000
}

fn parse_bool(raw: &str) -> Result<bool, A11yBootError> {
    if raw.eq_ignore_ascii_case("true") || raw == "1" {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") || raw == "0" {
        Ok(false)
    } else {
        Err(A11yBootError::InvalidProfileFormat("bad boolean value"))
    }
}
