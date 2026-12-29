// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` `#![forbid(unsafe_code)]` Composable Desktop modules for Wave 5 (`M136`):
//! - **Morph Reversible Semantic Layouts (`#297`, schema `"rustic-morph-v1"`):**
//!   Declarative app layout contracts, 6 presentation presets (`Professional`, `Simplified`,
//!   `SmallScreen`, `ChildFriendly`, `OlderUser`, `LowVision`), individual overrides, pinned
//!   common action strip (`Save`, `Print`, `Share`), visual editing, validated offline
//!   text-to-layout proposals, non-mutating preview, one-key reset (`Super+Alt+M`), schema
//!   upgrade fallback, malformed/interrupted save recovery, and unconditional protection of
//!   mandatory warnings, `ADR-0007` approvals, and security indicators.
//! - **Permission-Scoped Ambient Desktop Panels (`#299`, schema `"rustic-ambient-v1"`):**
//!   Declarative read-only `AmbientPanelSpec` with 9 fixture panel kinds, honest status
//!   semantics (`Healthy`, `Stale`, `Unavailable`, `Error` — never showing stale/unknown/
//!   failed/disconnected as `Healthy`), zero embedded credentials (`credentials_embedded == false`),
//!   strict view-vs-action separation (consequential operations routed to Decision Inbox /
//!   `ADR-0007` confirmation), coalesced batched updates, hidden-panel pausing, bounded memory
//!   and network budgets, authorized offline snapshots, strict lock-screen & space-switch
//!   redaction (`leaked_private_or_cred_count == 0`), subscription cleanup on delete/revoke,
//!   idle scaling benchmark, and fault isolation (`desktop_input_stalled == false`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0006`, `ADR-0007`):
//! - `SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL == true`: layout simplification changes visual
//!   presentation only and never grants, widens, or replaces `ADR-0002` authority checks.
//! - 100% offline and Clean Edition (`--no-default-features`, 0% AI) compatible.

mod ambient;
mod ambient_fixtures;
mod morph;
mod morph_contract;
mod morph_verify;

use alloc::string::String;
use core::fmt;

use crate::universal_clipboard::is_excluded_secret_text;

pub use ambient::{
    AmbientActionHandoff, AmbientBatchTickReport, AmbientDesktop, AmbientDesktopView,
    AmbientHealthStatus, AmbientInputDispatchResult, AmbientPanelKind, AmbientPanelLayout,
    AmbientPanelRuntime, AmbientPanelSpec, AmbientPollObservation, AmbientRenderedPanel,
    AmbientSourceBinding, AmbientVisualEdit, OfflineSnapshot,
};
pub use ambient_fixtures::{
    AmbientFaultIsolationReport, AmbientPanelPreview, AmbientScalingBenchmarkReport,
    AmbientScalingSample, benchmark_idle_scaling, fixture_ambient_panels,
    propose_ambient_panel_from_text, verify_ambient_fault_isolation,
};
pub use morph::{
    MorphControlOverride, MorphControlProtection, MorphControlSpec, MorphCustomizationMask,
    MorphEffectiveLayout, MorphLayoutContract, MorphLayoutProposal, MorphPreset, MorphPreview,
    MorphRenderedControl, MorphResetReport, MorphSession, MorphUpgradeReport, MorphUserProfile,
    MorphVisualEdit, PinnedActionKind,
};
pub use morph_verify::{
    FixtureDocumentState, MorphConditionComparison, MorphConditionMetrics, MorphDisplayCondition,
    MorphEquivalenceReport, MorphRecoveryKind, MorphRecoveryReport, compare_rendering_conditions,
    decode_morph_profile, encode_morph_profile, fixture_document_editor_contract,
    fixture_finance_ledger_contract, recover_morph_profile, verify_preset_equivalence,
    verify_simplified_not_access_control,
};

/// Stable schema identifier for Morph reversible semantic layouts (`#297`).
pub const MORPH_SCHEMA: &str = "rustic-morph-v1";
/// Stable schema identifier for Permission-Scoped Ambient Desktop panels (`#299`).
pub const AMBIENT_SCHEMA: &str = "rustic-ambient-v1";
/// One-key global shortcut restoring default Morph layout without touching document state.
pub const MORPH_RESET_SHORTCUT: &str = "Super+Alt+M";
/// Explicit security invariant: simplified visual layouts are NEVER an access-control boundary.
pub const SIMPLIFIED_LAYOUT_IS_NOT_ACCESS_CONTROL: bool = true;
/// Maximum declarative controls permitted in one [`MorphLayoutContract`].
pub const MAX_MORPH_CONTROLS: usize = 64;
/// Maximum per-user control overrides permitted in one [`MorphUserProfile`].
pub const MAX_MORPH_OVERRIDES: usize = 64;
/// Maximum ambient panels permitted concurrently on one [`AmbientDesktop`].
pub const MAX_AMBIENT_PANELS: usize = 32;
/// Hard per-panel in-memory ceiling (bytes) for cached summaries and offline snapshots.
pub const MAX_PANEL_MEMORY_BYTES: usize = 16 * 1024;
/// Hard global in-memory ceiling (bytes) across all ambient panels on a desktop.
pub const MAX_TOTAL_AMBIENT_MEMORY_BYTES: usize = 128 * 1024;
/// Hard per-poll network byte ceiling for a single ambient panel connector.
pub const MAX_PANEL_NETWORK_BYTES: usize = 8 * 1024;
/// Hard per-poll wall-time budget (ms) before a slow panel is fault-isolated without stalling UI.
pub const MAX_PANEL_POLL_BUDGET_MS: u64 = 50;
/// Minimum allowed refresh interval (ms) to prevent busy-poll wakeup storms.
pub const MIN_PANEL_REFRESH_INTERVAL_MS: u64 = 1_000;
/// Default coalesced batch cadence (ms) for idle ambient updates.
pub const DEFAULT_AMBIENT_BATCH_CADENCE_MS: u64 = 10_000;
/// Replacement marker emitted for redacted ambient panels on a locked screen.
pub const REDACTED_LOCKED_TEXT: &str = "[REDACTED: LOCKED]";
/// Replacement marker emitted for panels hidden outside the active `SpaceId`.
pub const REDACTED_SPACE_TEXT: &str = "[REDACTED: HIDDEN SPACE]";

/// Always `true`: Morph and Ambient Desktop compile and execute cleanly with `--no-default-features`.
pub const fn clean_edition_compatible() -> bool {
    true
}

/// Reflects whether the optional `ai-ui` Cargo feature is compiled in (`false` in Clean Edition).
pub const fn ai_ui_compiled() -> bool {
    cfg!(feature = "ai-ui")
}

/// Fail-closed error type shared by Morph (`#297`) and Ambient Desktop (`#299`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComposableError {
    UnknownPreset(String),
    UnknownControl(String),
    InvalidControlId(String),
    InvalidContract(&'static str),
    MandatoryControlProtected {
        control_id: String,
        protection: MorphControlProtection,
    },
    UnsupportedCustomization {
        control_id: String,
        reason: &'static str,
    },
    MalformedLayout(&'static str),
    InterruptedSave(&'static str),
    InvalidShortcut(String),
    AuthorityDenied(&'static str),
    CapacityExceeded,
    UnknownPanel(String),
    DuplicatePanel(String),
    InvalidPanelSpec(&'static str),
    WriteConnectorForbidden {
        panel_id: String,
    },
    EmbeddedCredentialsForbidden {
        panel_id: String,
    },
    UnauthorizedSpace {
        panel_id: String,
        space_id: String,
    },
    GrantRequired {
        connector_id: String,
    },
    BudgetExceeded {
        panel_id: String,
        kind: &'static str,
    },
}

impl fmt::Display for ComposableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPreset(p) => write!(f, "unknown morph preset '{p}'"),
            Self::UnknownControl(id) => write!(f, "unknown control '{id}'"),
            Self::InvalidControlId(id) => write!(f, "invalid control id '{id}'"),
            Self::InvalidContract(r) => write!(f, "invalid layout contract: {r}"),
            Self::MandatoryControlProtected {
                control_id,
                protection,
            } => write!(
                f,
                "mandatory protected control '{control_id}' ({}) cannot be hidden or relabeled",
                protection.as_str()
            ),
            Self::UnsupportedCustomization { control_id, reason } => {
                write!(f, "unsupported customization for '{control_id}': {reason}")
            }
            Self::MalformedLayout(r) => write!(f, "malformed morph layout: {r}"),
            Self::InterruptedSave(r) => write!(f, "interrupted morph layout save: {r}"),
            Self::InvalidShortcut(s) => write!(f, "invalid reset shortcut '{s}'"),
            Self::AuthorityDenied(r) => write!(f, "ADR-0002 authority denied: {r}"),
            Self::CapacityExceeded => f.write_str("composable desktop capacity limit exceeded"),
            Self::UnknownPanel(id) => write!(f, "unknown ambient panel '{id}'"),
            Self::DuplicatePanel(id) => write!(f, "duplicate ambient panel '{id}'"),
            Self::InvalidPanelSpec(r) => write!(f, "invalid ambient panel spec: {r}"),
            Self::WriteConnectorForbidden { panel_id } => {
                write!(
                    f,
                    "ambient panel '{panel_id}' must use a scoped read-only connector"
                )
            }
            Self::EmbeddedCredentialsForbidden { panel_id } => write!(
                f,
                "ambient panel '{panel_id}' must never embed credentials or secret tokens"
            ),
            Self::UnauthorizedSpace { panel_id, space_id } => write!(
                f,
                "ambient panel '{panel_id}' is not authorized in space '{space_id}'"
            ),
            Self::GrantRequired { connector_id } => {
                write!(
                    f,
                    "connector '{connector_id}' requires an active ADR-0002 read grant"
                )
            }
            Self::BudgetExceeded { panel_id, kind } => {
                write!(f, "ambient panel '{panel_id}' exceeded {kind} budget")
            }
        }
    }
}

impl core::error::Error for ComposableError {}

/// Returns `true` if `raw` carries any credential, secret token, `/vault` path, or private key marker.
pub(crate) fn contains_secret_or_cred_marker(raw: &str) -> bool {
    if is_excluded_secret_text(raw) {
        return true;
    }
    let lo = raw.to_ascii_lowercase();
    const EXTRA_MARKERS: [&str; 14] = [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "bearer ",
        "password=",
        "api_key=",
        "secret=",
        "token=",
        "begin private key",
        "/vault",
        ".pem",
        ".key",
        "credentials_embedded=true",
    ];
    EXTRA_MARKERS.iter().any(|m| lo.contains(m))
}

/// Validates a short ASCII identifier (`1..=64` chars, alphanumeric / `-` / `_` / `.` / `:`).
pub(crate) fn is_valid_ident(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}
