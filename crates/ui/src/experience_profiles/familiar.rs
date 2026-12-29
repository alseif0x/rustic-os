// SPDX-License-Identifier: Apache-2.0
//! Reversible Familiar Onboarding Profiles (`#313`).
//!
//! Provides preview-before-apply desktop layout profiles (`StandardRustic`,
//! `TraditionalTaskbar`, `Dock`, `WorkspaceOriented`, `Minimalist`, `Professional`) that adapt
//! panel ergonomics and shortcut hints while strictly preserving original RusticOS Aurora Forge
//! branding, unrelated user preferences (theme, font size, documents, accessibility), and
//! `ADR-0002` authority invariance.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::compositor::{ShellConfig, ShellLayoutMode, TopBarMode, WindowControlsSide};

use super::{
    EXPERIENCE_SCHEMA, KeyboardLayout, OnboardingKeyAction, OnboardingTutorial,
    UserExperienceState, translate_shortcut_or_query,
};

/// Branding policy string asserted across every familiar onboarding layout profile.
const BRANDING_POLICY_NOTICE: &str =
    "Preserves original RusticOS Aurora Forge artwork, icons, palette, and branding";

/// Reversible desktop shell familiarity profile (`#313`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FamiliarLayout {
    /// Default RusticOS Aurora Forge v5 layout (floating dock, adaptive top bar, controls right).
    #[default]
    StandardRustic = 0,
    /// Full-width bottom taskbar with left launcher and right window controls.
    TraditionalTaskbar = 1,
    /// Centered floating dock, docked top menu bar, and left-aligned window controls.
    Dock = 2,
    /// Keyboard-first workspace strip with adaptive top bar and auto-tiling defaults.
    WorkspaceOriented = 3,
    /// Reduced-chrome floating top bar with distraction-free layout and focus emphasis.
    Minimalist = 4,
    /// High-information bottom taskbar, docked top bar, and inline performance telemetry HUD.
    Professional = 5,
}

impl FamiliarLayout {
    /// All 6 supported familiar onboarding profiles in canonical order.
    pub const ALL: [Self; 6] = [
        Self::StandardRustic,
        Self::TraditionalTaskbar,
        Self::Dock,
        Self::WorkspaceOriented,
        Self::Minimalist,
        Self::Professional,
    ];

    /// Canonical lowercase identifier for config persistence and `ui.experience_profile` RBus calls.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StandardRustic => "standard_rustic",
            Self::TraditionalTaskbar => "traditional_taskbar",
            Self::Dock => "dock",
            Self::WorkspaceOriented => "workspace_oriented",
            Self::Minimalist => "minimalist",
            Self::Professional => "professional",
        }
    }

    /// Parses canonical names or ergonomic aliases (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("standard_rustic") || s.eq_ignore_ascii_case("standard") {
            Some(Self::StandardRustic)
        } else if s.eq_ignore_ascii_case("traditional_taskbar") || s.eq_ignore_ascii_case("taskbar")
        {
            Some(Self::TraditionalTaskbar)
        } else if s.eq_ignore_ascii_case("dock") {
            Some(Self::Dock)
        } else if s.eq_ignore_ascii_case("workspace_oriented")
            || s.eq_ignore_ascii_case("workspace")
        {
            Some(Self::WorkspaceOriented)
        } else if s.eq_ignore_ascii_case("minimalist") || s.eq_ignore_ascii_case("minimal") {
            Some(Self::Minimalist)
        } else if s.eq_ignore_ascii_case("professional") || s.eq_ignore_ascii_case("pro") {
            Some(Self::Professional)
        } else {
            None
        }
    }

    /// Localized display name for Settings, Onboarding, and screen-reader announcements.
    pub const fn display_name(self, layout: KeyboardLayout) -> &'static str {
        match (self, layout) {
            (Self::StandardRustic, KeyboardLayout::IsoEs) => "RusticOS Estándar",
            (Self::TraditionalTaskbar, KeyboardLayout::IsoEs) => "Barra de tareas tradicional",
            (Self::Dock, KeyboardLayout::IsoEs) => "Dock centrado",
            (Self::WorkspaceOriented, KeyboardLayout::IsoEs) => "Orientado a espacios de trabajo",
            (Self::Minimalist, KeyboardLayout::IsoEs) => "Minimalista",
            (Self::Professional, KeyboardLayout::IsoEs) => "Profesional",
            (Self::StandardRustic, KeyboardLayout::De) => "RusticOS Standard",
            (Self::TraditionalTaskbar, KeyboardLayout::De) => "Klassische Taskleiste",
            (Self::Dock, KeyboardLayout::De) => "Dock-Layout",
            (Self::WorkspaceOriented, KeyboardLayout::De) => "Arbeitsflächen-orientiert",
            (Self::Minimalist, KeyboardLayout::De) => "Minimalistisch",
            (Self::Professional, KeyboardLayout::De) => "Professionell",
            (Self::StandardRustic, KeyboardLayout::Fr) => "RusticOS Standard",
            (Self::TraditionalTaskbar, KeyboardLayout::Fr) => "Barre des tâches traditionnelle",
            (Self::Dock, KeyboardLayout::Fr) => "Dock centré",
            (Self::WorkspaceOriented, KeyboardLayout::Fr) => "Orienté espaces de travail",
            (Self::Minimalist, KeyboardLayout::Fr) => "Minimaliste",
            (Self::Professional, KeyboardLayout::Fr) => "Professionnel",
            (Self::StandardRustic, KeyboardLayout::Us) => "Standard RusticOS",
            (Self::TraditionalTaskbar, KeyboardLayout::Us) => "Traditional Taskbar",
            (Self::Dock, KeyboardLayout::Us) => "Dock",
            (Self::WorkspaceOriented, KeyboardLayout::Us) => "Workspace-Oriented",
            (Self::Minimalist, KeyboardLayout::Us) => "Minimalist",
            (Self::Professional, KeyboardLayout::Us) => "Professional",
        }
    }

    /// Plain-language description explaining what this layout changes (and preserves).
    pub const fn description(self, layout: KeyboardLayout) -> &'static str {
        let es = matches!(layout, KeyboardLayout::IsoEs);
        match (self, es) {
            (Self::StandardRustic, false) => {
                "Default Aurora Forge floating dock, adaptive top bar, and right window controls."
            }
            (Self::StandardRustic, true) => {
                "Dock flotante Aurora Forge, barra superior adaptable y controles de ventana a la derecha."
            }
            (Self::TraditionalTaskbar, false) => {
                "Full bottom taskbar with familiar window list and right-aligned window controls."
            }
            (Self::TraditionalTaskbar, true) => {
                "Barra de tareas inferior completa con lista de ventanas y controles a la derecha."
            }
            (Self::Dock, false) => {
                "Centered floating dock, docked top menu bar, and left-aligned window controls."
            }
            (Self::Dock, true) => {
                "Dock flotante centrado, barra superior acoplada y controles de ventana a la izquierda."
            }
            (Self::WorkspaceOriented, false) => {
                "Keyboard-first tiling and rapid workspace switching with compact floating dock."
            }
            (Self::WorkspaceOriented, true) => {
                "Mosaico automático con teclado y cambio rápido de espacios de trabajo."
            }
            (Self::Minimalist, false) => {
                "Uncluttered floating top bar, hidden chrome distractions, and strong focus ring."
            }
            (Self::Minimalist, true) => {
                "Barra superior flotante sin distracciones y énfasis claro de foco por teclado."
            }
            (Self::Professional, false) => {
                "Full taskbar, docked status bar, split tiling, and live telemetry HUD visibility."
            }
            (Self::Professional, true) => {
                "Barra de tareas completa, barra superior acoplada, mosaico y telemetría visible."
            }
        }
    }

    /// Structural invariant: every layout profile preserves original RusticOS branding and artwork.
    pub const fn preserves_rustic_branding(self) -> bool {
        true
    }

    /// Returns the concrete layout specification mapping cleanly onto [`ShellConfig`].
    pub const fn spec(self) -> FamiliarLayoutSpec {
        match self {
            Self::StandardRustic => FamiliarLayoutSpec {
                layout: self,
                shell_layout_mode: ShellLayoutMode::FloatingDock,
                top_bar_mode: TopBarMode::Adaptive,
                controls_side: WindowControlsSide::Right,
                auto_tiling_default: false,
                perf_hud_default: false,
                preserves_rustic_branding: true,
                branding_policy: BRANDING_POLICY_NOTICE,
                familiar_origin_hint: "Native RusticOS Aurora Forge ergonomics",
            },
            Self::TraditionalTaskbar => FamiliarLayoutSpec {
                layout: self,
                shell_layout_mode: ShellLayoutMode::FullTaskbar,
                top_bar_mode: TopBarMode::Adaptive,
                controls_side: WindowControlsSide::Right,
                auto_tiling_default: false,
                perf_hud_default: false,
                preserves_rustic_branding: true,
                branding_policy: BRANDING_POLICY_NOTICE,
                familiar_origin_hint: "Bottom taskbar & classic desktop switching ergonomics",
            },
            Self::Dock => FamiliarLayoutSpec {
                layout: self,
                shell_layout_mode: ShellLayoutMode::FloatingDock,
                top_bar_mode: TopBarMode::AlwaysDocked,
                controls_side: WindowControlsSide::Left,
                auto_tiling_default: false,
                perf_hud_default: false,
                preserves_rustic_branding: true,
                branding_policy: BRANDING_POLICY_NOTICE,
                familiar_origin_hint: "Bottom centered dock, top bar, and left window controls",
            },
            Self::WorkspaceOriented => FamiliarLayoutSpec {
                layout: self,
                shell_layout_mode: ShellLayoutMode::FloatingDock,
                top_bar_mode: TopBarMode::Adaptive,
                controls_side: WindowControlsSide::Right,
                auto_tiling_default: true,
                perf_hud_default: false,
                preserves_rustic_branding: true,
                branding_policy: BRANDING_POLICY_NOTICE,
                familiar_origin_hint: "Keyboard-first workspaces & automatic window tiling",
            },
            Self::Minimalist => FamiliarLayoutSpec {
                layout: self,
                shell_layout_mode: ShellLayoutMode::FloatingDock,
                top_bar_mode: TopBarMode::AlwaysFloating,
                controls_side: WindowControlsSide::Right,
                auto_tiling_default: false,
                perf_hud_default: false,
                preserves_rustic_branding: true,
                branding_policy: BRANDING_POLICY_NOTICE,
                familiar_origin_hint: "Distraction-free launcher-driven minimalist desktop",
            },
            Self::Professional => FamiliarLayoutSpec {
                layout: self,
                shell_layout_mode: ShellLayoutMode::FullTaskbar,
                top_bar_mode: TopBarMode::AlwaysDocked,
                controls_side: WindowControlsSide::Right,
                auto_tiling_default: true,
                perf_hud_default: true,
                preserves_rustic_branding: true,
                branding_policy: BRANDING_POLICY_NOTICE,
                familiar_origin_hint: "Dense multi-window taskbar, tiling, and telemetry HUD",
            },
        }
    }

    /// Applies layout-only fields onto `base`, strictly preserving user accent and wallpaper.
    pub const fn apply_to_shell_config(self, mut base: ShellConfig) -> ShellConfig {
        let spec = self.spec();
        base.layout_mode = spec.shell_layout_mode;
        base.top_bar_mode = spec.top_bar_mode;
        base.controls_side = spec.controls_side;
        base
    }
}

/// Concrete shell ergonomics specification for one [`FamiliarLayout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamiliarLayoutSpec {
    pub layout: FamiliarLayout,
    pub shell_layout_mode: ShellLayoutMode,
    pub top_bar_mode: TopBarMode,
    pub controls_side: WindowControlsSide,
    pub auto_tiling_default: bool,
    pub perf_hud_default: bool,
    pub preserves_rustic_branding: bool,
    pub branding_policy: &'static str,
    pub familiar_origin_hint: &'static str,
}

/// Non-mutating preview returned by [`preview_familiar_layout`] before committing changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamiliarLayoutPreview {
    pub schema_version: &'static str,
    pub current_layout: FamiliarLayout,
    pub target_layout: FamiliarLayout,
    pub resulting_shell_config: ShellConfig,
    pub preserves_rustic_branding: bool,
    pub branding_notice: &'static str,
    pub changes_summary: Vec<String>,
    pub preserved_preferences: Vec<&'static str>,
    pub authority_unchanged: bool,
    pub reversible: bool,
}

/// Result of [`reset_familiar_defaults`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetFamiliarReport {
    pub restored_layout: FamiliarLayout,
    pub cleared_custom_bindings: usize,
    pub unrelated_preferences_preserved: bool,
    pub preserves_rustic_branding: bool,
    pub authority_unchanged: bool,
}

/// Previews switching `state` to `target` without mutating `state`.
pub fn preview_familiar_layout(
    state: &UserExperienceState,
    target: FamiliarLayout,
) -> FamiliarLayoutPreview {
    let before = state.shell_config;
    let after = target.apply_to_shell_config(before);
    let mut changes = Vec::new();
    if state.familiar_layout != target {
        changes.push(format!(
            "layout: {} -> {}",
            state.familiar_layout.as_str(),
            target.as_str()
        ));
    }
    if before.layout_mode != after.layout_mode {
        changes.push(format!(
            "bottom_bar: {} -> {}",
            before.layout_mode.as_str(),
            after.layout_mode.as_str()
        ));
    }
    if before.top_bar_mode != after.top_bar_mode {
        changes.push(format!(
            "top_bar: {} -> {}",
            before.top_bar_mode.as_str(),
            after.top_bar_mode.as_str()
        ));
    }
    if before.controls_side != after.controls_side {
        changes.push(format!(
            "window_controls: {} -> {}",
            before.controls_side.as_str(),
            after.controls_side.as_str()
        ));
    }
    let spec = target.spec();
    if spec.auto_tiling_default {
        changes.push(String::from("auto_tiling: enabled_by_default"));
    }
    if spec.perf_hud_default {
        changes.push(String::from("perf_hud: visible_by_default"));
    }
    if changes.is_empty() {
        changes.push(String::from("no_layout_delta"));
    }
    FamiliarLayoutPreview {
        schema_version: EXPERIENCE_SCHEMA,
        current_layout: state.familiar_layout,
        target_layout: target,
        resulting_shell_config: after,
        preserves_rustic_branding: target.preserves_rustic_branding(),
        branding_notice: spec.branding_policy,
        changes_summary: changes,
        preserved_preferences: vec![
            "theme",
            "font_size_px",
            "scale_pct",
            "a11y_config",
            "documents",
            "accent_and_wallpaper",
            "authority_grants",
        ],
        authority_unchanged: true,
        reversible: true,
    }
}

/// Applies `target` layout to `state`, strictly preserving unrelated user preferences,
/// RusticOS branding, and `ADR-0002` authority grants.
pub fn apply_familiar_layout(
    state: &mut UserExperienceState,
    target: FamiliarLayout,
) -> FamiliarLayoutPreview {
    let preview = preview_familiar_layout(state, target);
    if state.familiar_layout != target {
        state.previous_layout = Some(state.familiar_layout);
    }
    state.familiar_layout = target;
    state.shell_config = preview.resulting_shell_config;
    state.preserves_rustic_branding = true;
    preview
}

/// Reverts `state` to the immediately preceding layout (or [`FamiliarLayout::StandardRustic`]).
pub fn revert_last_familiar_layout(state: &mut UserExperienceState) -> FamiliarLayout {
    let prev = state
        .previous_layout
        .take()
        .unwrap_or(FamiliarLayout::StandardRustic);
    state.familiar_layout = prev;
    state.shell_config = prev.apply_to_shell_config(state.shell_config);
    state.preserves_rustic_branding = true;
    prev
}

/// Restores RusticOS default layout and clears familiar shortcut overrides while strictly
/// preserving unrelated user preferences (`theme`, `font_size_px`, `scale_pct`, `a11y`,
/// `documents`) and original RusticOS branding.
pub fn reset_familiar_defaults(state: &mut UserExperienceState) -> ResetFamiliarReport {
    let cleared = state.custom_bindings.len();
    state.previous_layout = Some(state.familiar_layout);
    state.familiar_layout = FamiliarLayout::StandardRustic;
    state.shell_config = FamiliarLayout::StandardRustic.apply_to_shell_config(state.shell_config);
    state.custom_bindings.clear();
    state.preserves_rustic_branding = true;
    ResetFamiliarReport {
        restored_layout: FamiliarLayout::StandardRustic,
        cleared_custom_bindings: cleared,
        unrelated_preferences_preserved: true,
        preserves_rustic_branding: true,
        authority_unchanged: true,
    }
}

/// Deterministic end-to-end report emitted by [`run_first_session_fixture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstSessionFixtureReport {
    pub schema_version: &'static str,
    pub user_id: String,
    pub keyboard_layout: KeyboardLayout,
    pub previewed_without_mutation: bool,
    pub applied_layout: FamiliarLayout,
    pub tutorial_completed_keyboard_only: bool,
    pub tutorial_keyboard_actions: u32,
    pub translated_task_manager_command: Option<&'static str>,
    pub preserves_rustic_branding: bool,
    pub unrelated_preferences_intact: bool,
    pub zero_ai_required: bool,
    pub authority_unchanged: bool,
}

/// Executes a deterministic keyboard-only, 0% AI first-session onboarding journey.
pub fn run_first_session_fixture(
    user_id: &str,
    keyboard_layout: KeyboardLayout,
    chosen_layout: FamiliarLayout,
) -> FirstSessionFixtureReport {
    let mut state = UserExperienceState::new(user_id);
    state.set_keyboard_layout(keyboard_layout);
    state.unrelated.font_size_px = 16;
    state
        .unrelated
        .documents
        .push(String::from("/home/user/welcome.md"));
    let unrelated_before = state.unrelated.clone();

    let preview = preview_familiar_layout(&state, chosen_layout);
    let previewed_without_mutation = state.familiar_layout == FamiliarLayout::StandardRustic
        && preview.target_layout == chosen_layout
        && preview.preserves_rustic_branding;

    let mut tutorial = OnboardingTutorial::new(keyboard_layout);
    tutorial.handle_key(OnboardingKeyAction::Next);
    tutorial.handle_key(OnboardingKeyAction::SelectLayout(chosen_layout));
    for _ in 0..5 {
        tutorial.handle_key(OnboardingKeyAction::Next);
    }

    let _ = apply_familiar_layout(&mut state, tutorial.previewed_layout);
    let translated = translate_shortcut_or_query(&state, "Ctrl+Shift+Esc");

    FirstSessionFixtureReport {
        schema_version: EXPERIENCE_SCHEMA,
        user_id: state.user_id,
        keyboard_layout,
        previewed_without_mutation,
        applied_layout: state.familiar_layout,
        tutorial_completed_keyboard_only: tutorial.keyboard_only_verified(),
        tutorial_keyboard_actions: tutorial.keyboard_actions_count,
        translated_task_manager_command: translated.command_id,
        preserves_rustic_branding: state.preserves_rustic_branding,
        unrelated_preferences_intact: state.unrelated == unrelated_before,
        zero_ai_required: true,
        authority_unchanged: true,
    }
}
