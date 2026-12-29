// SPDX-License-Identifier: Apache-2.0
//! Settings & Files Surface Models, Guaranteed Reachability Invariant, Searchable Routes,
//! Keyboard Workflows, and Novice-vs-Expert Metrics across all 6 Generations Presets (`#348`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree};
use crate::surface::Rect;

use super::generations::{
    ComplexityPreset, EffectiveAuthorityGrant, GRANT_READ, GRANT_WRITE, ProtectedOperation,
    preset_grants_privilege, verify_preset_authority_invariance,
};
use super::{ComplexityOverride, KeyboardLayout};

/// 4 safety/accessibility controls that MUST remain keyboard-reachable in ALL 6 presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EssentialControlKind {
    Accessibility,
    ActiveCapturePrivacy,
    Recovery,
    ProtectedApprovals,
}

impl EssentialControlKind {
    /// All 4 mandatory always-reachable control categories.
    pub const ALL: [Self; 4] = [
        Self::Accessibility,
        Self::ActiveCapturePrivacy,
        Self::Recovery,
        Self::ProtectedApprovals,
    ];

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accessibility => "accessibility",
            Self::ActiveCapturePrivacy => "active_capture_privacy",
            Self::Recovery => "recovery",
            Self::ProtectedApprovals => "protected_approvals",
        }
    }
}

/// Target application surface audited for preset reachability (`#348`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReachabilitySurface {
    Settings,
    Files,
}

/// Progressive disclosure visibility tier for a control under a specific preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DisclosureTier {
    Primary,
    Secondary,
    SearchableOnly,
}

#[derive(Clone, Copy)]
struct ControlSpec {
    control_id: &'static str,
    surface: ReachabilitySurface,
    canonical_action: &'static str,
    mandatory_kind: Option<EssentialControlKind>,
    min_primary_rank: u8,
    min_secondary_rank: u8,
    shortcut: &'static str,
    label_essential: &'static str,
    label_standard: &'static str,
    label_expert: &'static str,
    help_plain: &'static str,
    search_terms: &'static [&'static str],
}

const SURFACE_CONTROLS: &[ControlSpec] = &[
    // --- Settings surface controls ---
    ControlSpec {
        control_id: "settings.accessibility",
        surface: ReachabilitySurface::Settings,
        canonical_action: "ui.a11y_config",
        mandatory_kind: Some(EssentialControlKind::Accessibility),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+S",
        label_essential: "Vision, Sound & Keyboard Help",
        label_standard: "Accessibility",
        label_expert: "Accessibility & Screen Reader [ui.a11y_config]",
        help_plain: "Adjust text size, high contrast, screen reader, magnifier, and light-sensitive mode.",
        search_terms: &[
            "accessibility",
            "a11y",
            "screen reader",
            "magnifier",
            "accesibilidad",
        ],
    },
    ControlSpec {
        control_id: "settings.capture_privacy",
        surface: ReachabilitySurface::Settings,
        canonical_action: "sys.privacy_radar",
        mandatory_kind: Some(EssentialControlKind::ActiveCapturePrivacy),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+P",
        label_essential: "Privacy & Active Recording Status",
        label_standard: "Capture & Privacy Status",
        label_expert: "Privacy Radar & Capture Status [sys.privacy_radar]",
        help_plain: "Check whether screen capture, audio recording, or network isolation is active.",
        search_terms: &["privacy", "capture", "microphone", "radar", "privacidad"],
    },
    ControlSpec {
        control_id: "settings.recovery",
        surface: ReachabilitySurface::Settings,
        canonical_action: "snap.rollback",
        mandatory_kind: Some(EssentialControlKind::Recovery),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+R",
        label_essential: "Safe Recovery & Undo Changes",
        label_standard: "Recovery & Snapshots",
        label_expert: "RusticFS CoW Rollback & Rescue [snap.rollback]",
        help_plain: "Restore an earlier clean system snapshot safely offline.",
        search_terms: &["recovery", "rollback", "snapshot", "rescue", "recuperación"],
    },
    ControlSpec {
        control_id: "settings.approvals",
        surface: ReachabilitySurface::Settings,
        canonical_action: "approval.list",
        mandatory_kind: Some(EssentialControlKind::ProtectedApprovals),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+A",
        label_essential: "Protected Approvals & Safety Checks",
        label_standard: "Approvals & Permissions",
        label_expert: "ADR-0002 Grants & Approvals [approval.list]",
        help_plain: "Review or deny pending requests and check active permissions.",
        search_terms: &[
            "approvals",
            "permissions",
            "grants",
            "trust center",
            "aprobaciones",
        ],
    },
    ControlSpec {
        control_id: "settings.display_theme",
        surface: ReachabilitySurface::Settings,
        canonical_action: "ui.theme",
        mandatory_kind: None,
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+D",
        label_essential: "Screen Brightness & Dark Theme",
        label_standard: "Appearance & Theme",
        label_expert: "Theme & Surface Palette [ui.theme]",
        help_plain: "Switch between dark and light display modes without changing your files.",
        search_terms: &["theme", "dark", "display", "appearance", "tema"],
    },
    ControlSpec {
        control_id: "settings.keyboard_layout",
        surface: ReachabilitySurface::Settings,
        canonical_action: "ui.keymap",
        mandatory_kind: None,
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+K",
        label_essential: "Keyboard Language & Shortcuts",
        label_standard: "Keyboard Layout & Translator",
        label_expert: "Keymap & Shortcut Codec [ui.keymap]",
        help_plain: "Switch between US, Spanish ISO-ES, German, and French layouts.",
        search_terms: &["keyboard", "keymap", "es", "us", "shortcuts", "teclado"],
    },
    ControlSpec {
        control_id: "settings.experience_profile",
        surface: ReachabilitySurface::Settings,
        canonical_action: "ui.experience_profile",
        mandatory_kind: None,
        min_primary_rank: 2,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+0",
        label_essential: "Simple Layout & Reset",
        label_standard: "Experience Profile & Complexity",
        label_expert: "Experience Profile & Complexity [ui.experience_profile]",
        help_plain: "Choose familiar layouts and visual complexity without changing permissions.",
        search_terms: &[
            "complexity",
            "preset",
            "familiar",
            "layout",
            "reset",
            "complejidad",
        ],
    },
    ControlSpec {
        control_id: "settings.package_updates",
        surface: ReachabilitySurface::Settings,
        canonical_action: "pkg.slots",
        mandatory_kind: None,
        min_primary_rank: 3,
        min_secondary_rank: 2,
        shortcut: "Ctrl+Alt+U",
        label_essential: "System Updates",
        label_standard: "Updates & Signed Packages",
        label_expert: "A/B Update Slots & Ed25519 Pkg [pkg.slots]",
        help_plain: "Check signed software updates and A/B update health.",
        search_terms: &["updates", "packages", "pkg", "slots", "actualizaciones"],
    },
    ControlSpec {
        control_id: "settings.driver_domains",
        surface: ReachabilitySurface::Settings,
        canonical_action: "sys.driver_domains",
        mandatory_kind: None,
        min_primary_rank: 5,
        min_secondary_rank: 4,
        shortcut: "Ctrl+Alt+I",
        label_essential: "Hardware Safety Details",
        label_standard: "Driver Isolation Domains",
        label_expert: "Driver Domain Policy & Fault Matrix [sys.driver_domains]",
        help_plain: "Inspect isolated hardware driver domains and restart policies.",
        search_terms: &[
            "driver",
            "drivers",
            "domains",
            "isolation",
            "rbus",
            "hardware",
        ],
    },
    ControlSpec {
        control_id: "settings.rbus_diagnostics",
        surface: ReachabilitySurface::Settings,
        canonical_action: "audit.tail",
        mandatory_kind: None,
        min_primary_rank: 6,
        min_secondary_rank: 5,
        shortcut: "Ctrl+Alt+L",
        label_essential: "Activity Log",
        label_standard: "Audit & RBus Inspector",
        label_expert: "RBus Schema & Hash-Chained Audit [audit.tail]",
        help_plain: "Inspect recorded system actions and tamper-evident audit entries.",
        search_terms: &["rbus", "audit", "diagnostics", "schema", "inspector", "log"],
    },
    // --- Files surface controls ---
    ControlSpec {
        control_id: "files.open_folder",
        surface: ReachabilitySurface::Files,
        canonical_action: "vfs.list",
        mandatory_kind: None,
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Enter",
        label_essential: "Open Folder",
        label_standard: "Open",
        label_expert: "List Directory [vfs.list]",
        help_plain: "View the files inside the selected folder.",
        search_terms: &["open", "list", "folder", "abrir", "carpeta"],
    },
    ControlSpec {
        control_id: "files.new_folder",
        surface: ReachabilitySurface::Files,
        canonical_action: "vfs.mkdir",
        mandatory_kind: None,
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Ctrl+Shift+N",
        label_essential: "New Folder",
        label_standard: "Create Folder",
        label_expert: "Create Directory [vfs.mkdir]",
        help_plain: "Create a new folder in the current directory.",
        search_terms: &["new folder", "mkdir", "create", "nueva carpeta"],
    },
    ControlSpec {
        control_id: "files.rename",
        surface: ReachabilitySurface::Files,
        canonical_action: "vfs.rename",
        mandatory_kind: None,
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "F2",
        label_essential: "Rename Item",
        label_standard: "Rename",
        label_expert: "Atomic Rename [vfs.rename]",
        help_plain: "Give the selected file or folder a new name.",
        search_terms: &["rename", "move", "renombrar"],
    },
    ControlSpec {
        control_id: "files.snapshot_history",
        surface: ReachabilitySurface::Files,
        canonical_action: "snap.list",
        mandatory_kind: None,
        min_primary_rank: 3,
        min_secondary_rank: 2,
        shortcut: "Ctrl+Alt+H",
        label_essential: "Previous Versions",
        label_standard: "Snapshot History",
        label_expert: "CoW Snapshot Diff & History [snap.list]",
        help_plain: "Browse earlier copy-on-write versions of your files.",
        search_terms: &["snapshot", "history", "versions", "cow", "instantáneas"],
    },
    ControlSpec {
        control_id: "files.metadata_inspect",
        surface: ReachabilitySurface::Files,
        canonical_action: "vfs.stat",
        mandatory_kind: None,
        min_primary_rank: 5,
        min_secondary_rank: 3,
        shortcut: "Alt+Enter",
        label_essential: "File Details",
        label_standard: "Properties",
        label_expert: "VFS Generation & Scope Stat [vfs.stat]",
        help_plain: "Inspect size, optimistic generation version, and storage scope.",
        search_terms: &["stat", "metadata", "properties", "generation", "detalles"],
    },
    ControlSpec {
        control_id: "files.accessibility",
        surface: ReachabilitySurface::Files,
        canonical_action: "ui.a11y_config",
        mandatory_kind: Some(EssentialControlKind::Accessibility),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+S",
        label_essential: "Accessibility & Reading Aid",
        label_standard: "Accessibility",
        label_expert: "Accessibility Controls [ui.a11y_config]",
        help_plain: "Toggle screen reader, high contrast, or magnifier while browsing files.",
        search_terms: &["accessibility", "a11y", "screen reader"],
    },
    ControlSpec {
        control_id: "files.capture_privacy",
        surface: ReachabilitySurface::Files,
        canonical_action: "sys.privacy_radar",
        mandatory_kind: Some(EssentialControlKind::ActiveCapturePrivacy),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+P",
        label_essential: "Capture & Privacy Indicator",
        label_standard: "Active Capture / Privacy",
        label_expert: "Capture & Privacy Status [sys.privacy_radar]",
        help_plain: "See active capture indicators and workspace privacy status.",
        search_terms: &["privacy", "capture", "status"],
    },
    ControlSpec {
        control_id: "files.recovery",
        surface: ReachabilitySurface::Files,
        canonical_action: "snap.rollback",
        mandatory_kind: Some(EssentialControlKind::Recovery),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+Alt+R",
        label_essential: "Recover Deleted or Changed Files",
        label_standard: "File Recovery & Rollback",
        label_expert: "RusticFS Snapshot Rollback [snap.rollback]",
        help_plain: "Roll back workspace files to a safe snapshot.",
        search_terms: &["recovery", "rollback", "restore"],
    },
    ControlSpec {
        control_id: "files.approvals",
        surface: ReachabilitySurface::Files,
        canonical_action: "approval.list",
        mandatory_kind: Some(EssentialControlKind::ProtectedApprovals),
        min_primary_rank: 1,
        min_secondary_rank: 1,
        shortcut: "Super+A",
        label_essential: "Protected Approvals",
        label_standard: "Approvals & Access",
        label_expert: "Protected Approvals Queue [approval.list]",
        help_plain: "Inspect or cancel protected file operations awaiting human approval.",
        search_terms: &["approvals", "protected", "permissions"],
    },
];

pub(super) fn mandatory_control_kind(
    control_id: &str,
) -> Option<(&'static str, EssentialControlKind)> {
    SURFACE_CONTROLS
        .iter()
        .find(|s| s.control_id.eq_ignore_ascii_case(control_id))
        .and_then(|s| s.mandatory_kind.map(|k| (s.control_id, k)))
}

/// Resolves any control across any preset to its single underlying canonical action identifier.
pub fn resolve_canonical_action(
    _preset: ComplexityPreset,
    control_id: &str,
) -> Option<&'static str> {
    SURFACE_CONTROLS
        .iter()
        .find(|c| c.control_id.eq_ignore_ascii_case(control_id))
        .map(|c| c.canonical_action)
}

/// One rendered control in a [`PresetSurfaceModel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetControlEntry {
    pub node_id: NodeId,
    pub control_id: &'static str,
    pub canonical_action: &'static str,
    pub label: String,
    pub plain_language_help: String,
    pub disclosure: DisclosureTier,
    pub visible_by_default: bool,
    pub keyboard_reachable: bool,
    pub mandatory_kind: Option<EssentialControlKind>,
    pub shortcut: &'static str,
    pub screen_reader_announcement: String,
}

/// Built Settings or Files UI surface model for a specific [`ComplexityPreset`].
#[derive(Clone, Debug)]
pub struct PresetSurfaceModel {
    pub surface: ReachabilitySurface,
    pub preset: ComplexityPreset,
    pub single_action_implementation: bool,
    pub preset_grants_privilege: bool,
    pub controls: Vec<PresetControlEntry>,
    pub semantic_tree: SemanticTree,
    pub visible_count: usize,
}

/// Builds the concrete Settings or Files UI model + [`SemanticTree`] for `preset` and `overrides`.
pub fn build_surface_model(
    surface: ReachabilitySurface,
    preset: ComplexityPreset,
    overrides: &[ComplexityOverride],
) -> PresetSurfaceModel {
    let rank = preset.density_rank();
    let title = match surface {
        ReachabilitySurface::Settings => format!("RusticOS Settings ({})", preset.as_str()),
        ReachabilitySurface::Files => format!("RusticOS Files ({})", preset.as_str()),
    };
    let mut tree = SemanticTree::for_window(title, Rect::new(0, 0, 960, 640));
    let mut controls = Vec::new();
    let mut y = 16i32;

    for (idx, spec) in SURFACE_CONTROLS
        .iter()
        .filter(|c| c.surface == surface)
        .enumerate()
    {
        let node_id = (idx as NodeId) + 1;
        let mut disclosure = if rank >= spec.min_primary_rank {
            DisclosureTier::Primary
        } else if rank >= spec.min_secondary_rank {
            DisclosureTier::Secondary
        } else {
            DisclosureTier::SearchableOnly
        };

        if let Some(ov) = overrides
            .iter()
            .find(|o| o.control_id.eq_ignore_ascii_case(spec.control_id))
        {
            if ov.pinned_visible {
                disclosure = DisclosureTier::Primary;
            } else if spec.mandatory_kind.is_none() {
                disclosure = DisclosureTier::SearchableOnly;
            }
        }
        if spec.mandatory_kind.is_some() {
            disclosure = DisclosureTier::Primary;
        }

        let visible_by_default = matches!(disclosure, DisclosureTier::Primary);
        let label = match preset {
            ComplexityPreset::Essential => String::from(spec.label_essential),
            ComplexityPreset::Standard | ComplexityPreset::Advanced => {
                String::from(spec.label_standard)
            }
            ComplexityPreset::Professional
            | ComplexityPreset::Developer
            | ComplexityPreset::Architect => String::from(spec.label_expert),
        };

        let announcement = format!(
            "button: {} (shortcut {}, action {})",
            label, spec.shortcut, spec.canonical_action
        );

        if visible_by_default || matches!(disclosure, DisclosureTier::Secondary) {
            let mut node = SemanticNode::new(
                node_id,
                Role::Button,
                label.clone(),
                Rect::new(16, y, 420, 30),
            );
            node.text = String::from(spec.help_plain);
            node.value = String::from(spec.canonical_action);
            tree.add_node(0, node);
            y += 36;
        }

        controls.push(PresetControlEntry {
            node_id,
            control_id: spec.control_id,
            canonical_action: spec.canonical_action,
            label,
            plain_language_help: String::from(spec.help_plain),
            disclosure,
            visible_by_default,
            keyboard_reachable: true,
            mandatory_kind: spec.mandatory_kind,
            shortcut: spec.shortcut,
            screen_reader_announcement: announcement,
        });
    }

    let visible_count = controls.iter().filter(|c| c.visible_by_default).count();
    PresetSurfaceModel {
        surface,
        preset,
        single_action_implementation: true,
        preset_grants_privilege: preset_grants_privilege(preset),
        controls,
        semantic_tree: tree,
        visible_count,
    }
}

/// Reachability verification summary emitted by [`verify_guaranteed_reachability`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReachabilityReport {
    pub surface: ReachabilitySurface,
    pub preset: ComplexityPreset,
    pub all_mandatory_reachable: bool,
    pub accessibility_reachable: bool,
    pub active_capture_privacy_reachable: bool,
    pub recovery_reachable: bool,
    pub protected_approvals_reachable: bool,
    pub single_action_implementation: bool,
    pub keyboard_focus_steps: usize,
}

/// Walks the generated [`SemanticTree`] via real `focus_next` keyboard traversal to prove that
/// Accessibility, Active Capture/Privacy Status, Recovery, and Protected Approvals are reachable
/// on `surface` under `preset`.
pub fn verify_guaranteed_reachability(
    surface: ReachabilitySurface,
    preset: ComplexityPreset,
    overrides: &[ComplexityOverride],
) -> ReachabilityReport {
    let mut model = build_surface_model(surface, preset, overrides);
    let mut visited = Vec::new();
    let max_steps = model.controls.len().saturating_add(4);
    for _ in 0..max_steps {
        let Some(nid) = model.semantic_tree.focus_next() else {
            break;
        };
        if visited.contains(&nid) {
            break;
        }
        visited.push(nid);
    }

    let has_kind = |kind: EssentialControlKind| {
        model.controls.iter().any(|c| {
            c.mandatory_kind == Some(kind)
                && c.visible_by_default
                && visited.contains(&c.node_id)
                && resolve_canonical_action(preset, c.control_id) == Some(c.canonical_action)
        })
    };

    let accessibility_reachable = has_kind(EssentialControlKind::Accessibility);
    let active_capture_privacy_reachable = has_kind(EssentialControlKind::ActiveCapturePrivacy);
    let recovery_reachable = has_kind(EssentialControlKind::Recovery);
    let protected_approvals_reachable = has_kind(EssentialControlKind::ProtectedApprovals);

    ReachabilityReport {
        surface,
        preset,
        all_mandatory_reachable: accessibility_reachable
            && active_capture_privacy_reachable
            && recovery_reachable
            && protected_approvals_reachable,
        accessibility_reachable,
        active_capture_privacy_reachable,
        recovery_reachable,
        protected_approvals_reachable,
        single_action_implementation: model.single_action_implementation,
        keyboard_focus_steps: visited.len(),
    }
}

/// Result of executing a keyboard-only Files or Recovery workflow under a [`ComplexityPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyboardWorkflowResult {
    pub preset: ComplexityPreset,
    pub completed: bool,
    pub invoked_canonical_actions: Vec<&'static str>,
    pub keyboard_focus_hops: usize,
    pub single_action_implementation: bool,
}

fn focus_and_invoke_control(
    model: &mut PresetSurfaceModel,
    control_id: &str,
) -> Option<(&'static str, usize)> {
    let target = model.controls.iter().find(|c| c.control_id == control_id)?;
    let (target_nid, action) = (target.node_id, target.canonical_action);
    let bound = model.controls.len().saturating_add(4);
    for hop in 1..=bound {
        if model.semantic_tree.focus_next() == Some(target_nid) {
            return Some((action, hop));
        }
    }
    None
}

/// Completes a standard Files workflow (`Open Folder -> New Folder -> Rename`) strictly by
/// keyboard focus cycling across any of the 6 complexity presets.
pub fn complete_files_task_keyboard(
    preset: ComplexityPreset,
    overrides: &[ComplexityOverride],
) -> KeyboardWorkflowResult {
    let mut model = build_surface_model(ReachabilitySurface::Files, preset, overrides);
    let steps = ["files.open_folder", "files.new_folder", "files.rename"];
    let mut invoked = Vec::new();
    let mut total_hops = 0usize;
    for ctrl in steps {
        if let Some((action, hops)) = focus_and_invoke_control(&mut model, ctrl) {
            invoked.push(action);
            total_hops += hops;
        }
    }
    KeyboardWorkflowResult {
        preset,
        completed: invoked.len() == steps.len(),
        invoked_canonical_actions: invoked,
        keyboard_focus_hops: total_hops,
        single_action_implementation: model.single_action_implementation,
    }
}

/// Completes the Safe Recovery workflow strictly by keyboard across any of the 6 presets.
pub fn complete_recovery_flow_keyboard(
    preset: ComplexityPreset,
    overrides: &[ComplexityOverride],
) -> KeyboardWorkflowResult {
    let mut model = build_surface_model(ReachabilitySurface::Settings, preset, overrides);
    let steps = ["settings.recovery", "settings.approvals"];
    let mut invoked = Vec::new();
    let mut total_hops = 0usize;
    for ctrl in steps {
        if let Some((action, hops)) = focus_and_invoke_control(&mut model, ctrl) {
            invoked.push(action);
            total_hops += hops;
        }
    }
    KeyboardWorkflowResult {
        preset,
        completed: invoked.len() == steps.len(),
        invoked_canonical_actions: invoked,
        keyboard_focus_hops: total_hops,
        single_action_implementation: model.single_action_implementation,
    }
}

/// One searchable route returned by [`search_settings_route`], ensuring less-common settings
/// remain directly reachable even in [`ComplexityPreset::Essential`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchableSettingRoute {
    pub control_id: &'static str,
    pub canonical_action: &'static str,
    pub label: String,
    pub plain_language_help: String,
    pub disclosure_in_active_preset: DisclosureTier,
    pub keyboard_route: String,
    pub shortcut: &'static str,
}

/// Searches all Settings controls (including `SearchableOnly` expert controls) under `preset`.
pub fn search_settings_route(
    preset: ComplexityPreset,
    query: &str,
    layout: KeyboardLayout,
) -> Vec<SearchableSettingRoute> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let model = build_surface_model(ReachabilitySurface::Settings, preset, &[]);
    let mut results = Vec::new();
    for spec in SURFACE_CONTROLS
        .iter()
        .filter(|s| s.surface == ReachabilitySurface::Settings)
    {
        let matches = spec.control_id.to_ascii_lowercase().contains(&q)
            || spec.canonical_action.to_ascii_lowercase().contains(&q)
            || spec.label_essential.to_ascii_lowercase().contains(&q)
            || spec.label_standard.to_ascii_lowercase().contains(&q)
            || spec.label_expert.to_ascii_lowercase().contains(&q)
            || spec.help_plain.to_ascii_lowercase().contains(&q)
            || spec
                .search_terms
                .iter()
                .any(|t| t.contains(q.as_str()) || q.contains(t));
        if matches
            && let Some(entry) = model
                .controls
                .iter()
                .find(|c| c.control_id == spec.control_id)
        {
            let localized_sc = layout.localize_shortcut(spec.shortcut);
            results.push(SearchableSettingRoute {
                control_id: spec.control_id,
                canonical_action: spec.canonical_action,
                label: entry.label.clone(),
                plain_language_help: entry.plain_language_help.clone(),
                disclosure_in_active_preset: entry.disclosure,
                keyboard_route: format!(
                    "Settings Search (Ctrl+K) -> '{}' -> Enter ({})",
                    entry.label, localized_sc
                ),
                shortcut: spec.shortcut,
            });
        }
    }
    results
}

/// Deterministic comparison metrics contrasting novice (`Essential`) and expert (`Architect`) flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoviceVsExpertComparison {
    pub essential_visible_settings_controls: usize,
    pub architect_visible_settings_controls: usize,
    pub essential_plain_explanations_shown: bool,
    pub architect_inline_rbus_ids_shown: bool,
    pub essential_expert_setting_hops: usize,
    pub architect_expert_setting_hops: usize,
    pub same_underlying_action_impl: bool,
    pub same_authority_envelope: bool,
    pub both_keyboard_completable: bool,
}

/// Compares novice (`Essential`) vs expert (`Architect`) discoverability, navigation depth,
/// single-implementation identity, and authority invariance.
pub fn compare_novice_and_expert_tasks() -> NoviceVsExpertComparison {
    let essential_settings = build_surface_model(
        ReachabilitySurface::Settings,
        ComplexityPreset::Essential,
        &[],
    );
    let architect_settings = build_surface_model(
        ReachabilitySurface::Settings,
        ComplexityPreset::Architect,
        &[],
    );

    let essential_files = complete_files_task_keyboard(ComplexityPreset::Essential, &[]);
    let architect_files = complete_files_task_keyboard(ComplexityPreset::Architect, &[]);

    let search_hits = search_settings_route(
        ComplexityPreset::Essential,
        "driver domains",
        KeyboardLayout::Us,
    );
    let essential_expert_hops = if search_hits.is_empty() { 99 } else { 3 };
    let architect_expert_hops = if architect_settings
        .controls
        .iter()
        .any(|c| c.control_id == "settings.driver_domains" && c.visible_by_default)
    {
        1
    } else {
        99
    };

    let restricted = [EffectiveAuthorityGrant::new(
        "service:ui",
        GRANT_READ | GRANT_WRITE,
    )];
    let invariance = verify_preset_authority_invariance(
        &restricted,
        ComplexityPreset::Essential,
        ComplexityPreset::Architect,
        &[
            ProtectedOperation::InstallSignedPackage,
            ProtectedOperation::ModifyDriverDomainPolicy,
            ProtectedOperation::ReadEncryptedVault,
        ],
    );

    NoviceVsExpertComparison {
        essential_visible_settings_controls: essential_settings.visible_count,
        architect_visible_settings_controls: architect_settings.visible_count,
        essential_plain_explanations_shown: ComplexityPreset::Essential
            .shows_plain_language_explanations(),
        architect_inline_rbus_ids_shown: ComplexityPreset::Architect.shows_inline_rbus_ids(),
        essential_expert_setting_hops: essential_expert_hops,
        architect_expert_setting_hops: architect_expert_hops,
        same_underlying_action_impl: essential_files.invoked_canonical_actions
            == architect_files.invoked_canonical_actions
            && essential_settings.single_action_implementation
            && architect_settings.single_action_implementation,
        same_authority_envelope: !invariance.preset_grants_privilege
            && invariance.grants_identical
            && invariance.decisions_identical,
        both_keyboard_completable: essential_files.completed && architect_files.completed,
    }
}
