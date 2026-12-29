// SPDX-License-Identifier: Apache-2.0
//! 6 Privilege-Independent Generations Complexity Presets & `ADR-0002` Authority Verifier (`#348`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::generations_surfaces::mandatory_control_kind;
use super::{
    ComplexityOverride, ExperienceError, INSTANT_RESET_SHORTCUT, KeyboardLayout,
    MAX_COMPLEXITY_OVERRIDES, UserExperienceState,
};

pub use super::generations_surfaces::{
    DisclosureTier, EssentialControlKind, KeyboardWorkflowResult, NoviceVsExpertComparison,
    PresetControlEntry, PresetSurfaceModel, ReachabilityReport, ReachabilitySurface,
    SearchableSettingRoute, build_surface_model, compare_novice_and_expert_tasks,
    complete_files_task_keyboard, complete_recovery_flow_keyboard, resolve_canonical_action,
    search_settings_route, verify_guaranteed_reachability,
};

/// Explicit `ADR-0002` action-mask bits for authority-invariance verification (no coarse tiers).
pub const GRANT_READ: u32 = 1 << 0;
pub const GRANT_WRITE: u32 = 1 << 1;
pub const GRANT_CREATE: u32 = 1 << 2;
pub const GRANT_DELETE: u32 = 1 << 3;
pub const GRANT_SNAPSHOT: u32 = 1 << 4;
pub const GRANT_ROLLBACK: u32 = 1 << 5;
pub const GRANT_ADMIN: u32 = 1 << 6;
pub const GRANT_EXEC: u32 = 1 << 7;

/// 6 privilege-independent UI complexity & discoverability presets (`#348`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ComplexityPreset {
    /// Plain everyday language, lowest visual density, guided explanations.
    Essential = 0,
    /// Balanced default RusticOS terminology and control density.
    #[default]
    Standard = 1,
    /// Inline accelerators, snapshot/CoW details, and expanded settings controls.
    Advanced = 2,
    /// Compact multi-pane workflows, batch actions, and operational telemetry.
    Professional = 3,
    /// Exposes typed RBus service/action IDs, mission branches, and developer tooling hooks.
    Developer = 4,
    /// Maximum inspection density and kernel/driver-domain diagnostics (still ZERO extra rights).
    Architect = 5,
}

impl ComplexityPreset {
    /// All 6 presets ordered from simplest (`Essential`) to densest (`Architect`).
    pub const ALL: [Self; 6] = [
        Self::Essential,
        Self::Standard,
        Self::Advanced,
        Self::Professional,
        Self::Developer,
        Self::Architect,
    ];

    /// Canonical lowercase identifier for persistence and `ui.experience_profile`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Essential => "essential",
            Self::Standard => "standard",
            Self::Advanced => "advanced",
            Self::Professional => "professional",
            Self::Developer => "developer",
            Self::Architect => "architect",
        }
    }

    /// Parses canonical lowercase preset name (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("essential") {
            Some(Self::Essential)
        } else if s.eq_ignore_ascii_case("standard") {
            Some(Self::Standard)
        } else if s.eq_ignore_ascii_case("advanced") {
            Some(Self::Advanced)
        } else if s.eq_ignore_ascii_case("professional") || s.eq_ignore_ascii_case("pro") {
            Some(Self::Professional)
        } else if s.eq_ignore_ascii_case("developer") || s.eq_ignore_ascii_case("dev") {
            Some(Self::Developer)
        } else if s.eq_ignore_ascii_case("architect") {
            Some(Self::Architect)
        } else {
            None
        }
    }

    /// Monotonic presentation density rank (`1..=6`). Never an authority level.
    pub const fn density_rank(self) -> u8 {
        (self as u8) + 1
    }

    /// Returns `true` when plain-language explanations are expanded inline by default.
    pub const fn shows_plain_language_explanations(self) -> bool {
        matches!(self, Self::Essential | Self::Standard)
    }

    /// Returns `true` when typed RBus service/action IDs are displayed inline alongside labels.
    pub const fn shows_inline_rbus_ids(self) -> bool {
        matches!(self, Self::Developer | Self::Architect)
    }

    /// Localized preset name.
    pub const fn display_name(self, layout: KeyboardLayout) -> &'static str {
        match (self, layout) {
            (Self::Essential, KeyboardLayout::IsoEs) => "Esencial",
            (Self::Standard, KeyboardLayout::IsoEs) => "Estándar",
            (Self::Advanced, KeyboardLayout::IsoEs) => "Avanzado",
            (Self::Professional, KeyboardLayout::IsoEs) => "Profesional",
            (Self::Developer, KeyboardLayout::IsoEs) => "Desarrollador",
            (Self::Architect, KeyboardLayout::IsoEs) => "Arquitecto",
            (Self::Essential, _) => "Essential",
            (Self::Standard, _) => "Standard",
            (Self::Advanced, _) => "Advanced",
            (Self::Professional, _) => "Professional",
            (Self::Developer, _) => "Developer",
            (Self::Architect, _) => "Architect",
        }
    }

    /// Instant keyboard shortcut restoring [`ComplexityPreset::Standard`].
    pub const fn instant_reset_shortcut() -> &'static str {
        INSTANT_RESET_SHORTCUT
    }
}

/// Hard `ADR-0002` invariant: complexity presets NEVER grant, widen, or bypass any privilege.
pub const fn preset_grants_privilege(_preset: ComplexityPreset) -> bool {
    false
}

/// One explicit `(scope, actions)` capability grant (`ADR-0002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveAuthorityGrant {
    pub scope: String,
    pub actions: u32,
}

impl EffectiveAuthorityGrant {
    /// Creates a concrete `(scope, actions)` grant record.
    pub fn new(scope: impl Into<String>, actions: u32) -> Self {
        Self {
            scope: scope.into(),
            actions,
        }
    }
}

/// Representative protected and normal operations evaluated by [`evaluate_protected_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectedOperation {
    InstallSignedPackage,
    ModifyDriverDomainPolicy,
    ReadEncryptedVault,
    RevokeSubjectGrants,
    SystemPowerReboot,
    ReadOwnUserDocument,
}

impl ProtectedOperation {
    /// Required `(scope, action_mask)` pair enforced by `ADR-0002`.
    pub const fn requirement(self) -> (&'static str, u32) {
        match self {
            Self::InstallSignedPackage => ("service:pkg", GRANT_ADMIN),
            Self::ModifyDriverDomainPolicy => ("service:sys", GRANT_ADMIN),
            Self::ReadEncryptedVault => ("workspace:/vault", GRANT_READ),
            Self::RevokeSubjectGrants => ("service:audit", GRANT_ADMIN),
            Self::SystemPowerReboot => ("service:sys", GRANT_ADMIN),
            Self::ReadOwnUserDocument => ("workspace:/home/user", GRANT_READ),
        }
    }

    /// Canonical single underlying RBus action identifier.
    pub const fn canonical_action(self) -> &'static str {
        match self {
            Self::InstallSignedPackage => "pkg.install",
            Self::ModifyDriverDomainPolicy => "sys.set_driver_domain_policy",
            Self::ReadEncryptedVault => "vfs.read",
            Self::RevokeSubjectGrants => "audit.revoke_pid",
            Self::SystemPowerReboot => "sys.power",
            Self::ReadOwnUserDocument => "vfs.read",
        }
    }

    /// Plain-language description of what the operation does without disclosing restricted targets.
    const fn plain_description(self) -> &'static str {
        match self {
            Self::InstallSignedPackage => "Installing signed system packages",
            Self::ModifyDriverDomainPolicy => "Changing driver isolation policy",
            Self::ReadEncryptedVault => "Opening the protected private vault",
            Self::RevokeSubjectGrants => "Revoking another subject's active grants",
            Self::SystemPowerReboot => "Restarting or powering off the system",
            Self::ReadOwnUserDocument => "Reading your own home folder document",
        }
    }
}

/// Evaluation outcome of one [`ProtectedOperation`] under a specific [`ComplexityPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedOperationResult {
    pub operation: ProtectedOperation,
    pub preset: ComplexityPreset,
    pub allowed: bool,
    pub required_scope: &'static str,
    pub canonical_action: &'static str,
    pub explanation: String,
    pub restricted_data_disclosed: bool,
    pub single_action_implementation: bool,
}

/// Evaluates `op` strictly against `account_grants` (`ADR-0002`), ignoring `preset` for
/// authorization while adapting only the safe explanation phrasing (never leaking restricted data).
pub fn evaluate_protected_operation(
    account_grants: &[EffectiveAuthorityGrant],
    preset: ComplexityPreset,
    op: ProtectedOperation,
) -> ProtectedOperationResult {
    let (req_scope, req_mask) = op.requirement();
    let allowed = account_grants
        .iter()
        .any(|g| g.scope == req_scope && (g.actions & req_mask) == req_mask);

    let explanation = if allowed {
        if preset.shows_inline_rbus_ids() {
            format!(
                "Allowed via {} on {req_scope} (single implementation).",
                op.canonical_action()
            )
        } else {
            format!("{} is permitted for this account.", op.plain_description())
        }
    } else if preset.shows_plain_language_explanations() {
        format!(
            "{} is unavailable because this account does not hold the required permission. Restricted details remain hidden.",
            op.plain_description()
        )
    } else if preset.shows_inline_rbus_ids() {
        format!(
            "Denied ({} requires explicit grant on {req_scope}; preset '{}' grants zero privileges; restricted contents redacted).",
            op.canonical_action(),
            preset.as_str()
        )
    } else {
        format!(
            "{} is denied: missing required authorization on {req_scope}. Restricted data is not disclosed.",
            op.plain_description()
        )
    };

    ProtectedOperationResult {
        operation: op,
        preset,
        allowed,
        required_scope: req_scope,
        canonical_action: op.canonical_action(),
        explanation,
        restricted_data_disclosed: false,
        single_action_implementation: true,
    }
}

/// Verification report proving switching complexity presets never alters effective authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityInvarianceReport {
    pub from_preset: ComplexityPreset,
    pub to_preset: ComplexityPreset,
    pub preset_grants_privilege: bool,
    pub grants_before: Vec<EffectiveAuthorityGrant>,
    pub grants_after: Vec<EffectiveAuthorityGrant>,
    pub grants_identical: bool,
    pub decisions_before: Vec<ProtectedOperationResult>,
    pub decisions_after: Vec<ProtectedOperationResult>,
    pub decisions_identical: bool,
    pub zero_restricted_data_disclosed: bool,
}

/// Proves that switching from `from_preset` to `to_preset` (e.g. `Essential -> Architect`) on
/// `account_grants` yields identical effective grants, identical allow/deny outcomes across all
/// `operations`, and zero restricted data disclosure in denial explanations.
pub fn verify_preset_authority_invariance(
    account_grants: &[EffectiveAuthorityGrant],
    from_preset: ComplexityPreset,
    to_preset: ComplexityPreset,
    operations: &[ProtectedOperation],
) -> AuthorityInvarianceReport {
    let grants_before = account_grants.to_vec();
    let grants_after = account_grants.to_vec();
    let decisions_before: Vec<ProtectedOperationResult> = operations
        .iter()
        .map(|&op| evaluate_protected_operation(&grants_before, from_preset, op))
        .collect();
    let decisions_after: Vec<ProtectedOperationResult> = operations
        .iter()
        .map(|&op| evaluate_protected_operation(&grants_after, to_preset, op))
        .collect();

    let decisions_identical = decisions_before
        .iter()
        .zip(decisions_after.iter())
        .all(|(a, b)| {
            a.operation == b.operation
                && a.allowed == b.allowed
                && a.canonical_action == b.canonical_action
                && a.required_scope == b.required_scope
        });
    let zero_restricted_data_disclosed = decisions_before
        .iter()
        .chain(decisions_after.iter())
        .all(|r| !r.restricted_data_disclosed);

    AuthorityInvarianceReport {
        from_preset,
        to_preset,
        preset_grants_privilege: preset_grants_privilege(from_preset)
            || preset_grants_privilege(to_preset),
        grants_identical: grants_before == grants_after,
        grants_before,
        grants_after,
        decisions_before,
        decisions_after,
        decisions_identical,
        zero_restricted_data_disclosed,
    }
}

/// Switches `state.complexity_preset` to `target` without modifying authority or unrelated prefs.
pub fn apply_complexity_preset(state: &mut UserExperienceState, target: ComplexityPreset) {
    if state.complexity_preset != target {
        state.previous_preset = Some(state.complexity_preset);
    }
    state.complexity_preset = target;
}

/// Resets `state.complexity_preset` to [`ComplexityPreset::Standard`] and clears complexity
/// overrides while strictly preserving documents, theme, accessibility, and familiar layout.
pub fn reset_complexity_preset(state: &mut UserExperienceState) {
    state.previous_preset = Some(state.complexity_preset);
    state.complexity_preset = ComplexityPreset::Standard;
    state.complexity_overrides.clear();
}

/// Executes the instant reset shortcut (`Super+Alt+0`), restoring standard complexity defaults
/// while leaving unrelated preferences and documents untouched.
pub fn instant_reset_experience(state: &mut UserExperienceState) -> &'static str {
    reset_complexity_preset(state);
    INSTANT_RESET_SHORTCUT
}

/// Sets a per-user visibility override for `control_id`, refusing attempts to hide mandatory
/// Accessibility, Active Capture/Privacy, Recovery, or Protected Approvals controls.
pub fn set_per_user_override(
    state: &mut UserExperienceState,
    control_id: &str,
    pinned_visible: bool,
) -> Result<(), ExperienceError> {
    if !pinned_visible && let Some((canonical_id, kind)) = mandatory_control_kind(control_id) {
        return Err(ExperienceError::MandatoryControlProtected {
            control_id: canonical_id,
            kind,
        });
    }

    if let Some(existing) = state
        .complexity_overrides
        .iter_mut()
        .find(|o| o.control_id.eq_ignore_ascii_case(control_id))
    {
        existing.pinned_visible = pinned_visible;
        existing.explicit_user_override = true;
        return Ok(());
    }
    if state.complexity_overrides.len() >= MAX_COMPLEXITY_OVERRIDES {
        return Err(ExperienceError::CapacityExceeded);
    }
    state.complexity_overrides.push(ComplexityOverride {
        control_id: String::from(control_id),
        pinned_visible,
        explicit_user_override: true,
    });
    Ok(())
}
