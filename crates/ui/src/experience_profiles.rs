// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Reversible Familiar Onboarding Profiles & Multi-Layout Shortcut
//! Translator (`#313`) and 6 Privilege-Independent Generations Complexity Presets (`#348`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0006`, `ADR-0007`):
//! - **Original RusticOS Branding Preserved (`preserves_rustic_branding == true`):**
//!   Familiar layout profiles adapt panel layout, window-control side, and shortcut hints for
//!   comfort without mimicking third-party logos, artwork, or trademarked themes.
//! - **Strict Authority Independence (`preset_grants_privilege() == false`):**
//!   Switching between `Essential`, `Standard`, `Advanced`, `Professional`, `Developer`, and
//!   `Architect` changes presentation density, terminology, and inline explanations ONLY. It
//!   never grants, widens, or bypasses any `ADR-0002` capability grant.
//! - **Single Underlying Action Implementation (`single_action_implementation == true`):**
//!   All 6 presets map directly onto the exact same canonical action identifiers and services.
//! - **Guaranteed Reachability Across All 6 Presets:**
//!   Accessibility, active capture/privacy status, recovery, and protected approvals stay
//!   keyboard-reachable and screen-reader-announced in every preset on both Settings and Files.
//! - **Reserved Trusted & Assistive Shortcut Protection (`ADR-0007`):**
//!   `Ctrl+Alt+Del`, Trusted System Prompt confirm/cancel, emergency takeover, and assistive
//!   technology chords (`Super+Alt+S`, `Super+Plus`) are never silently overridden.
//! - **Clean Edition Compatibility:**
//!   100% offline, 0% AI, `#![no_std]`, `#![forbid(unsafe_code)]`, compiling identically under
//!   `--no-default-features`.

mod familiar;
mod generations;
mod generations_surfaces;
mod shortcut_catalog;
mod shortcuts;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::compositor::{A11yConfig, ShellConfig, ThemeMode};
use crate::semantic::{Role, SemanticNode, SemanticTree};
use crate::surface::Rect;

pub use familiar::{
    FamiliarLayout, FamiliarLayoutPreview, FamiliarLayoutSpec, FirstSessionFixtureReport,
    ResetFamiliarReport, apply_familiar_layout, preview_familiar_layout, reset_familiar_defaults,
    revert_last_familiar_layout, run_first_session_fixture,
};
pub use generations::{
    AuthorityInvarianceReport, ComplexityPreset, DisclosureTier, EffectiveAuthorityGrant,
    EssentialControlKind, GRANT_ADMIN, GRANT_CREATE, GRANT_DELETE, GRANT_EXEC, GRANT_READ,
    GRANT_ROLLBACK, GRANT_SNAPSHOT, GRANT_WRITE, KeyboardWorkflowResult, NoviceVsExpertComparison,
    PresetControlEntry, PresetSurfaceModel, ProtectedOperation, ProtectedOperationResult,
    ReachabilityReport, ReachabilitySurface, SearchableSettingRoute, apply_complexity_preset,
    build_surface_model, compare_novice_and_expert_tasks, complete_files_task_keyboard,
    complete_recovery_flow_keyboard, evaluate_protected_operation, instant_reset_experience,
    preset_grants_privilege, reset_complexity_preset, resolve_canonical_action,
    search_settings_route, set_per_user_override, verify_guaranteed_reachability,
    verify_preset_authority_invariance,
};
pub use shortcuts::{
    KeyboardLayout, ShortcutBindingOutcome, ShortcutCatalogEntry, ShortcutConflictKind,
    ShortcutTranslation, assign_custom_binding, canonicalize_shortcut, detect_shortcut_conflict,
    screen_reader_shortcut_label, shortcut_catalog, suggest_safe_alternatives,
    translate_shortcut_or_query,
};

/// Stable schema identifier for RusticOS Familiar Profiles & Generations Presets (`#313`/`#348`).
pub const EXPERIENCE_SCHEMA: &str = "rustic-experience-v1";
/// Current numeric preference schema version for upgrade migrations.
pub const EXPERIENCE_SCHEMA_VERSION: u32 = 1;
/// Instant keyboard shortcut restoring standard Generations complexity defaults.
pub const INSTANT_RESET_SHORTCUT: &str = "Super+Alt+0";
/// Maximum per-user custom shortcut bindings retained in [`UserExperienceState`].
pub const MAX_CUSTOM_BINDINGS: usize = 64;
/// Maximum per-user complexity visibility overrides retained in [`UserExperienceState`].
pub const MAX_COMPLEXITY_OVERRIDES: usize = 64;

/// Errors returned by experience profile, shortcut binding, preset override, or upgrade operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExperienceError {
    UnknownFamiliarLayout(String),
    UnknownComplexityPreset(String),
    UnknownKeyboardLayout(String),
    UnknownCommand(String),
    InvalidShortcut(String),
    MandatoryControlProtected {
        control_id: &'static str,
        kind: EssentialControlKind,
    },
    CapacityExceeded,
    UnsupportedSchemaVersion {
        found: u32,
        target: u32,
    },
}

impl fmt::Display for ExperienceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownFamiliarLayout(s) => write!(f, "unknown familiar layout '{s}'"),
            Self::UnknownComplexityPreset(s) => write!(f, "unknown complexity preset '{s}'"),
            Self::UnknownKeyboardLayout(s) => write!(f, "unknown keyboard layout '{s}'"),
            Self::UnknownCommand(s) => write!(f, "unknown RusticOS command '{s}'"),
            Self::InvalidShortcut(s) => write!(f, "invalid shortcut syntax '{s}'"),
            Self::MandatoryControlProtected { control_id, kind } => write!(
                f,
                "mandatory control '{control_id}' ({}) must remain keyboard-reachable in all presets",
                kind.as_str()
            ),
            Self::CapacityExceeded => f.write_str("maximum experience preference capacity reached"),
            Self::UnsupportedSchemaVersion { found, target } => {
                write!(f, "cannot downgrade schema version {found} to {target}")
            }
        }
    }
}

impl core::error::Error for ExperienceError {}

/// Unrelated user preferences that MUST be strictly preserved across familiar layout switches,
/// complexity preset changes, resets, and preference upgrades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserUnrelatedPreferences {
    pub theme: ThemeMode,
    pub font_size_px: u16,
    pub scale_pct: u16,
    pub a11y: A11yConfig,
    pub documents: Vec<String>,
    pub custom_wallpaper_explicit: bool,
}

impl Default for UserUnrelatedPreferences {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            font_size_px: 14,
            scale_pct: 100,
            a11y: A11yConfig::default(),
            documents: Vec::new(),
            custom_wallpaper_explicit: false,
        }
    }
}

/// One explicit per-user shortcut customization bound to a native RusticOS command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserShortcutBinding {
    pub command_id: String,
    pub shortcut: String,
    pub layout: KeyboardLayout,
    pub explicit_user_override: bool,
}

/// One explicit per-user control visibility override layered on top of a [`ComplexityPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComplexityOverride {
    pub control_id: String,
    pub pinned_visible: bool,
    pub explicit_user_override: bool,
}

/// Complete per-user experience profile state (`#313` + `#348`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserExperienceState {
    pub schema_version: u32,
    pub user_id: String,
    pub familiar_layout: FamiliarLayout,
    pub previous_layout: Option<FamiliarLayout>,
    pub complexity_preset: ComplexityPreset,
    pub previous_preset: Option<ComplexityPreset>,
    pub keyboard_layout: KeyboardLayout,
    pub shell_config: ShellConfig,
    pub custom_bindings: Vec<UserShortcutBinding>,
    pub complexity_overrides: Vec<ComplexityOverride>,
    pub unrelated: UserUnrelatedPreferences,
    pub preserves_rustic_branding: bool,
}

impl UserExperienceState {
    /// Creates a new default RusticOS experience profile for `user_id`.
    pub fn new(user_id: impl Into<String>) -> Self {
        Self {
            schema_version: EXPERIENCE_SCHEMA_VERSION,
            user_id: user_id.into(),
            familiar_layout: FamiliarLayout::StandardRustic,
            previous_layout: None,
            complexity_preset: ComplexityPreset::Standard,
            previous_preset: None,
            keyboard_layout: KeyboardLayout::Us,
            shell_config: ShellConfig::default(),
            custom_bindings: Vec::new(),
            complexity_overrides: Vec::new(),
            unrelated: UserUnrelatedPreferences::default(),
            preserves_rustic_branding: true,
        }
    }

    /// Attaches explicit unrelated preferences (theme, font size, documents, accessibility).
    pub fn with_unrelated(mut self, unrelated: UserUnrelatedPreferences) -> Self {
        self.unrelated = unrelated;
        self
    }

    /// Updates the active keyboard layout used for shortcut translation and localized labels.
    pub fn set_keyboard_layout(&mut self, layout: KeyboardLayout) {
        self.keyboard_layout = layout;
    }

    /// Looks up any explicit per-user shortcut bound to `command_id`.
    pub fn custom_binding_for(&self, command_id: &str) -> Option<&UserShortcutBinding> {
        self.custom_bindings
            .iter()
            .find(|b| b.command_id.eq_ignore_ascii_case(command_id))
    }
}

/// Ordered stages of the keyboard-first [`OnboardingTutorial`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OnboardingStepKind {
    WelcomeIdentity,
    FamiliarLayoutPreview,
    ShortcutTranslatorCheck,
    ComplexityPresetSelect,
    AccessibilityAndRecovery,
    SummaryAndConfirm,
}

impl OnboardingStepKind {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WelcomeIdentity => "welcome_identity",
            Self::FamiliarLayoutPreview => "familiar_layout_preview",
            Self::ShortcutTranslatorCheck => "shortcut_translator_check",
            Self::ComplexityPresetSelect => "complexity_preset_select",
            Self::AccessibilityAndRecovery => "accessibility_and_recovery",
            Self::SummaryAndConfirm => "summary_and_confirm",
        }
    }
}

/// One step rendered inside [`OnboardingTutorial`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnboardingStep {
    pub kind: OnboardingStepKind,
    pub title: String,
    pub guidance: String,
    pub keyboard_hint: String,
    pub screen_reader_announcement: String,
}

/// Keyboard-driven action accepted by [`OnboardingTutorial::handle_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnboardingKeyAction {
    Next,
    Back,
    Activate,
    Skip,
    Replay,
    SelectLayout(FamiliarLayout),
    SelectPreset(ComplexityPreset),
}

/// Keyboard-first, 100% offline onboarding tutorial for `#313` + `#348`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnboardingTutorial {
    steps: Vec<OnboardingStep>,
    current_step: usize,
    pub previewed_layout: FamiliarLayout,
    pub selected_preset: ComplexityPreset,
    pub keyboard_layout: KeyboardLayout,
    pub completed: bool,
    pub skipped: bool,
    pub keyboard_actions_count: u32,
}

impl OnboardingTutorial {
    /// Builds a localized, keyboard-first onboarding flow for `keyboard_layout`.
    pub fn new(keyboard_layout: KeyboardLayout) -> Self {
        let es = keyboard_layout == KeyboardLayout::IsoEs;
        let steps = vec![
            OnboardingStep {
                kind: OnboardingStepKind::WelcomeIdentity,
                title: String::from(if es {
                    "Bienvenido a RusticOS (identidad original)"
                } else {
                    "Welcome to RusticOS (Original Identity)"
                }),
                guidance: String::from(if es {
                    "RusticOS mantiene su propia marca Aurora Forge y nunca exige copiar otro sistema."
                } else {
                    "RusticOS keeps its own Aurora Forge branding and never requires imitating another OS."
                }),
                keyboard_hint: String::from(if es {
                    "Enter o Flecha derecha: continuar | Esc: omitir"
                } else {
                    "Enter or Right Arrow: continue | Esc: skip"
                }),
                screen_reader_announcement: String::from(if es {
                    "Paso 1 de 6: Bienvenido a RusticOS. Pulsa Enter para continuar o Escape para omitir."
                } else {
                    "Step 1 of 6: Welcome to RusticOS. Press Enter to continue or Escape to skip."
                }),
            },
            OnboardingStep {
                kind: OnboardingStepKind::FamiliarLayoutPreview,
                title: String::from(if es {
                    "Vista previa reversible de diseño familiar"
                } else {
                    "Reversible Familiar Layout Preview"
                }),
                guidance: String::from(if es {
                    "Previsualiza Barra de tareas tradicional, Dock o Estándar RusticOS antes de aplicar."
                } else {
                    "Preview Traditional Taskbar, Dock, Workspace, Minimalist, Professional, or Standard RusticOS before applying."
                }),
                keyboard_hint: String::from(
                    "Tab: elegir | Enter: continuar | Flecha izquierda: atrás",
                ),
                screen_reader_announcement: String::from(if es {
                    "Paso 2 de 6: Vista previa de diseño familiar reversible. Tus documentos y tema no cambian."
                } else {
                    "Step 2 of 6: Reversible familiar layout preview. Your documents and theme stay unchanged."
                }),
            },
            OnboardingStep {
                kind: OnboardingStepKind::ShortcutTranslatorCheck,
                title: String::from(if es {
                    "Traductor de atajos y protección de confianza"
                } else {
                    "Shortcut Translator & Trusted Shortcut Protection"
                }),
                guidance: String::from(if es {
                    "Escribe atajos familiares como Ctrl+Mayus+Esc o Win+E para encontrar comandos nativos. Ctrl+Alt+Supr y accesibilidad están protegidos."
                } else {
                    "Search familiar shortcuts like Ctrl+Shift+Esc or Win+E to find native commands. Ctrl+Alt+Del and accessibility chords stay protected."
                }),
                keyboard_hint: String::from("Enter: continuar | Flecha izquierda: atrás"),
                screen_reader_announcement: String::from(if es {
                    "Paso 3 de 6: Traductor de atajos para teclado ISO-ES. Los atajos del sistema de confianza nunca se sobrescriben."
                } else {
                    "Step 3 of 6: Multi-layout shortcut translator. Reserved trusted system shortcuts can never be overridden."
                }),
            },
            OnboardingStep {
                kind: OnboardingStepKind::ComplexityPresetSelect,
                title: String::from(if es {
                    "Preajustes de complejidad (sin privilegios extra)"
                } else {
                    "Generations Complexity Presets (Privilege-Independent)"
                }),
                guidance: String::from(if es {
                    "Elige Esencial hasta Arquitecto para ajustar densidad visual. Ningún preajuste otorga permisos."
                } else {
                    "Choose Essential through Architect to adjust visual density and terminology. Presets grant zero permissions."
                }),
                keyboard_hint: String::from("Super+Alt+0: restablecer estándar | Enter: continuar"),
                screen_reader_announcement: String::from(if es {
                    "Paso 4 de 6: Preajustes de complejidad independientes de privilegios ADR-0002."
                } else {
                    "Step 4 of 6: ADR-0002 privilege-independent complexity presets from Essential to Architect."
                }),
            },
            OnboardingStep {
                kind: OnboardingStepKind::AccessibilityAndRecovery,
                title: String::from(if es {
                    "Accesibilidad, privacidad y recuperación siempre accesibles"
                } else {
                    "Accessibility, Privacy & Recovery Always Reachable"
                }),
                guidance: String::from(if es {
                    "Lector de pantalla (Super+Alt+S), Lupa (Super+Más), recuperación (Super+Alt+R) y aprobaciones siguen disponibles en los 6 preajustes."
                } else {
                    "Screen reader (Super+Alt+S), Magnifier (Super+Plus), Recovery (Super+Alt+R), and Approvals remain reachable in all 6 presets."
                }),
                keyboard_hint: String::from("Enter: continuar | Flecha izquierda: atrás"),
                screen_reader_announcement: String::from(if es {
                    "Paso 5 de 6: Accesibilidad, estado de captura, recuperación y aprobaciones siempre alcanzables por teclado."
                } else {
                    "Step 5 of 6: Accessibility, capture status, recovery, and protected approvals stay keyboard-reachable everywhere."
                }),
            },
            OnboardingStep {
                kind: OnboardingStepKind::SummaryAndConfirm,
                title: String::from(if es {
                    "Resumen y confirmación reversible"
                } else {
                    "Summary & Reversible Confirmation"
                }),
                guidance: String::from(if es {
                    "Puedes revertir a RusticOS estándar en cualquier momento sin perder tus preferencias ni documentos."
                } else {
                    "You can restore Standard RusticOS defaults anytime without losing unrelated preferences or documents."
                }),
                keyboard_hint: String::from("Enter: finalizar | R: repetir"),
                screen_reader_announcement: String::from(if es {
                    "Paso 6 de 6: Resumen final. Pulsa Enter para finalizar el tutorial con teclado."
                } else {
                    "Step 6 of 6: Final summary. Press Enter to complete the keyboard-first tutorial."
                }),
            },
        ];
        Self {
            steps,
            current_step: 0,
            previewed_layout: FamiliarLayout::StandardRustic,
            selected_preset: ComplexityPreset::Standard,
            keyboard_layout,
            completed: false,
            skipped: false,
            keyboard_actions_count: 0,
        }
    }

    /// Returns the currently focused tutorial step.
    pub fn current(&self) -> &OnboardingStep {
        &self.steps[self.current_step]
    }

    /// Zero-based active step index (`0..steps.len()`).
    pub const fn step_index(&self) -> usize {
        self.current_step
    }

    /// Total number of tutorial steps.
    pub fn total_steps(&self) -> usize {
        self.steps.len()
    }

    /// Processes a single keyboard action, updating tutorial state deterministically.
    pub fn handle_key(&mut self, action: OnboardingKeyAction) -> &OnboardingStep {
        self.keyboard_actions_count = self.keyboard_actions_count.saturating_add(1);
        match action {
            OnboardingKeyAction::Next | OnboardingKeyAction::Activate => {
                if self.current_step + 1 < self.steps.len() {
                    self.current_step += 1;
                } else {
                    self.completed = true;
                    self.skipped = false;
                }
            }
            OnboardingKeyAction::Back => {
                self.current_step = self.current_step.saturating_sub(1);
            }
            OnboardingKeyAction::Skip => {
                self.skipped = true;
            }
            OnboardingKeyAction::Replay => {
                self.current_step = 0;
                self.completed = false;
                self.skipped = false;
            }
            OnboardingKeyAction::SelectLayout(layout) => {
                self.previewed_layout = layout;
            }
            OnboardingKeyAction::SelectPreset(preset) => {
                self.selected_preset = preset;
            }
        }
        self.current()
    }

    /// Returns `true` when the tutorial was finished entirely via keyboard actions.
    pub const fn keyboard_only_verified(&self) -> bool {
        self.completed && self.keyboard_actions_count > 0
    }

    /// Builds an accessible [`SemanticTree`] representing the active onboarding step.
    pub fn to_semantic_tree(&self, bounds: Rect) -> SemanticTree {
        let step = self.current();
        let mut tree = SemanticTree::for_window("RusticOS Onboarding Tutorial", bounds);
        let mut heading = SemanticNode::new(
            1,
            Role::Heading,
            step.title.clone(),
            Rect::new(16, 16, bounds.w.saturating_sub(32), 28),
        );
        heading.text = step.guidance.clone();
        tree.add_node(0, heading);

        let mut next_btn = SemanticNode::new(
            2,
            Role::Button,
            if self.current_step + 1 == self.steps.len() {
                "Finish Tutorial"
            } else {
                "Next Step"
            },
            Rect::new(16, 64, 140, 32),
        );
        next_btn.text = step.keyboard_hint.clone();
        tree.add_node(0, next_btn);

        let mut back_btn = SemanticNode::new(
            3,
            Role::Button,
            "Previous Step",
            Rect::new(168, 64, 128, 32),
        );
        back_btn.text = format!("Step {} of {}", self.current_step + 1, self.steps.len());
        tree.add_node(0, back_btn);

        let skip_btn = SemanticNode::new(
            4,
            Role::Button,
            "Skip Tutorial",
            Rect::new(308, 64, 120, 32),
        );
        tree.add_node(0, skip_btn);
        tree
    }
}

/// Reason a preserved user binding requires explicit review after a schema upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingReviewReason {
    CollidesWithNewReservedTrusted {
        reason: &'static str,
        adr_ref: &'static str,
    },
    CollidesWithAssistiveShortcut {
        a11y_feature: &'static str,
    },
    CollidesWithUpdatedDefault {
        new_default_command: String,
    },
}

/// Actionable review item emitted by [`merge_preferences_on_upgrade`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingReviewItem {
    pub command_id: String,
    pub binding: String,
    pub reason: BindingReviewReason,
    pub quarantined: bool,
    pub safe_alternatives: Vec<String>,
    pub screen_reader_notice: String,
}

/// Describes one new or updated shortcut rule introduced by an OS release upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeDefaultChange {
    pub command_id: String,
    pub new_default_shortcut: String,
    pub newly_reserved_trusted: bool,
}

/// Structured result of [`merge_preferences_on_upgrade`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeMergeReport {
    pub from_version: u32,
    pub to_version: u32,
    pub schema_id: &'static str,
    pub preserved_layout: FamiliarLayout,
    pub preserved_preset: ComplexityPreset,
    pub preserved_custom_bindings: Vec<UserShortcutBinding>,
    pub preserved_complexity_overrides: Vec<ComplexityOverride>,
    pub preserved_unrelated_prefs: bool,
    pub bindings_requiring_review: Vec<BindingReviewItem>,
    pub quarantined_reserved_conflicts: usize,
}

/// Upgrades `state` to `target_schema_version` while strictly preserving explicit user
/// customizations and unrelated preferences, flagging any bindings that now collide with
/// updated defaults, assistive technology chords, or newly reserved trusted system shortcuts.
pub fn merge_preferences_on_upgrade(
    state: &mut UserExperienceState,
    target_schema_version: u32,
    upgrade_changes: &[UpgradeDefaultChange],
) -> Result<UpgradeMergeReport, ExperienceError> {
    if target_schema_version < state.schema_version {
        return Err(ExperienceError::UnsupportedSchemaVersion {
            found: state.schema_version,
            target: target_schema_version,
        });
    }
    let from_version = state.schema_version;
    let layout = state.keyboard_layout;
    let mut review_items = Vec::new();
    let mut kept_bindings = Vec::new();
    let mut quarantined = 0usize;

    let snapshot = state.clone();
    for binding in state.custom_bindings.clone() {
        let canon = canonicalize_shortcut(&binding.shortcut, layout)
            .unwrap_or_else(|| binding.shortcut.clone());
        let mut collided_reserved = false;
        let mut flagged = false;

        match detect_shortcut_conflict(&snapshot, &canon, Some(&binding.command_id)) {
            ShortcutConflictKind::ReservedTrustedSystem {
                protection_reason,
                adr_ref,
            } => {
                collided_reserved = true;
                flagged = true;
                quarantined += 1;
                let alts = suggest_safe_alternatives(&snapshot, &binding.command_id, layout);
                review_items.push(BindingReviewItem {
                    command_id: binding.command_id.clone(),
                    binding: canon.clone(),
                    reason: BindingReviewReason::CollidesWithNewReservedTrusted {
                        reason: protection_reason,
                        adr_ref,
                    },
                    quarantined: true,
                    screen_reader_notice: format!(
                        "Upgrade review: binding {} for {} quarantined because it conflicts with reserved trusted shortcut ({adr_ref}).",
                        canon, binding.command_id
                    ),
                    safe_alternatives: alts,
                });
            }
            ShortcutConflictKind::AssistiveTechnology { a11y_feature, .. } => {
                flagged = true;
                let alts = suggest_safe_alternatives(&snapshot, &binding.command_id, layout);
                review_items.push(BindingReviewItem {
                    command_id: binding.command_id.clone(),
                    binding: canon.clone(),
                    reason: BindingReviewReason::CollidesWithAssistiveShortcut { a11y_feature },
                    quarantined: false,
                    screen_reader_notice: format!(
                        "Upgrade review: custom binding {} for {} overlaps assistive technology feature {a11y_feature}.",
                        canon, binding.command_id
                    ),
                    safe_alternatives: alts,
                });
            }
            _ => {}
        }

        if !flagged {
            for change in upgrade_changes {
                let change_canon = canonicalize_shortcut(&change.new_default_shortcut, layout)
                    .unwrap_or_else(|| change.new_default_shortcut.clone());
                if change_canon.eq_ignore_ascii_case(&canon)
                    && !change.command_id.eq_ignore_ascii_case(&binding.command_id)
                {
                    let alts = suggest_safe_alternatives(&snapshot, &binding.command_id, layout);
                    if change.newly_reserved_trusted {
                        collided_reserved = true;
                        quarantined += 1;
                        review_items.push(BindingReviewItem {
                            command_id: binding.command_id.clone(),
                            binding: canon.clone(),
                            reason: BindingReviewReason::CollidesWithNewReservedTrusted {
                                reason: "Newly reserved trusted system shortcut introduced on upgrade",
                                adr_ref: "ADR-0007",
                            },
                            quarantined: true,
                            screen_reader_notice: format!(
                                "Upgrade review: binding {} for {} quarantined due to new ADR-0007 reserved shortcut for {}.",
                                canon, binding.command_id, change.command_id
                            ),
                            safe_alternatives: alts,
                        });
                    } else {
                        review_items.push(BindingReviewItem {
                            command_id: binding.command_id.clone(),
                            binding: canon.clone(),
                            reason: BindingReviewReason::CollidesWithUpdatedDefault {
                                new_default_command: change.command_id.clone(),
                            },
                            quarantined: false,
                            screen_reader_notice: format!(
                                "Upgrade review: preserved custom binding {} for {}, which overlaps the new default shortcut for {}.",
                                canon, binding.command_id, change.command_id
                            ),
                            safe_alternatives: alts,
                        });
                    }
                    break;
                }
            }
        }

        // Preserve every explicit user binding unless it violates a non-overridable trusted system shortcut.
        if !collided_reserved {
            kept_bindings.push(binding);
        }
    }

    state.custom_bindings = kept_bindings.clone();
    state.schema_version = target_schema_version;
    state.preserves_rustic_branding = true;

    Ok(UpgradeMergeReport {
        from_version,
        to_version: target_schema_version,
        schema_id: EXPERIENCE_SCHEMA,
        preserved_layout: state.familiar_layout,
        preserved_preset: state.complexity_preset,
        preserved_custom_bindings: kept_bindings,
        preserved_complexity_overrides: state.complexity_overrides.clone(),
        preserved_unrelated_prefs: true,
        bindings_requiring_review: review_items,
        quarantined_reserved_conflicts: quarantined,
    })
}
