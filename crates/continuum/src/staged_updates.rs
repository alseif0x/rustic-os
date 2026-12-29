// SPDX-License-Identifier: Apache-2.0
//! Focus/Battery-Aware Staged Updates, Crash-Safe Activation, Restart-Loop Breaker,
//! and Deterministic Clean Uninstall Accounting (`#261`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0008`, `ADR-0009`):
//! - Enforces strictly ad-free update preferences (`ad_free_guaranteed: true`, zero sponsored
//!   placements), explicit update timing windows, bandwidth capping, and appearance / user
//!   customization preservation.
//! - Gates background staging on [`FocusState`], [`PowerState`], timing window, and free disk
//!   headroom while staying 100% manual & AI-disabled (Clean Edition) compatible.
//! - Persists a checksummed [`StagedCommitRecord`] directly on `RusticFs<D>` alongside a pinned
//!   last-known-good CoW snapshot so interrupted staging, power loss during activation, and
//!   startup crashes recover cleanly without restart loops (`MAX_CONSECUTIVE_BOOT_FAILURES = 2`)
//!   while preserving unsaved user drafts and `/home` + `/var/data` documents byte-for-byte.
//! - Provides deterministic [`uninstall_with_accounting`] over [`rustic_pkg::PkgManager`]
//!   preserving shared dependencies, user data, and accounting for all remaining files,
//!   permissions, and background jobs.

mod manager;
mod pkg_fs;
mod uninstall;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_pkg::PkgError;
use rustic_rusticfs::Error as FsError;

pub use manager::{
    ActivationReport, BootReconcileOutcome, InterruptionRecoveryReport, StagedCommitRecord,
    StagedUpdateManager, StagedUpdatePhase, StagingOutcome, StartupFailureOutcome,
};
pub use pkg_fs::RusticFsPkgFs;
pub use uninstall::{
    AppStartupCheck, BackgroundJobRecord, CleanUninstallReport, PackagePermissionRecord,
    PreservedUserFile, RemainingFileAccount, SharedDependencyRetention, uninstall_with_accounting,
    verify_installed_app_starts,
};

/// Stable versioned schema identifier for `#261` staged update records and reports.
pub const STAGED_UPDATES_SCHEMA_VERSION: &str = "continuum-staged-updates-v1";

/// Persistent path on `RusticFs<D>` storing the checksummed [`StagedCommitRecord`].
pub const STAGED_COMMIT_RECORD_PATH: &str = "/var/pkg/staged-commit.rec";

/// Persistent directory on `RusticFs<D>` storing staged `.rpkg` archives before activation.
pub const STAGING_ARCHIVE_DIR: &str = "/var/pkg/staging";

/// Restart-loop breaker threshold: after 2 consecutive startup failures, automatically roll
/// back to the pinned last-known-good CoW snapshot while preserving unsaved user drafts.
pub const MAX_CONSECUTIVE_BOOT_FAILURES: u8 = 2;

/// Minimum reserve 4 KiB blocks kept free on `RusticFs<D>` during staging to prevent volume
/// exhaustion.
pub const DEFAULT_MIN_FREE_RESERVE_BLOCKS: u64 = 16;

/// Allowed UTC hour window for background update staging (`[start_hour_utc, end_hour_utc]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateTimingWindow {
    pub start_hour_utc: u8,
    pub end_hour_utc: u8,
    /// When `true`, background auto-staging is deferred until an explicit manual trigger.
    pub manual_only: bool,
}

impl UpdateTimingWindow {
    /// Checks whether `hour_utc` (`0..=23`) falls inside this window (supports overnight wrap).
    pub const fn contains_hour(self, hour_utc: u8) -> bool {
        if hour_utc > 23 {
            return false;
        }
        if self.start_hour_utc <= self.end_hour_utc {
            hour_utc >= self.start_hour_utc && hour_utc <= self.end_hour_utc
        } else {
            hour_utc >= self.start_hour_utc || hour_utc <= self.end_hour_utc
        }
    }
}

/// User desktop appearance profile strictly preserved across staged updates and rollbacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppearanceProfile {
    pub theme_id: String,
    pub accent_hex: String,
    pub font_scale_pct: u16,
    pub layout_preset: String,
}

impl Default for AppearanceProfile {
    fn default() -> Self {
        Self {
            theme_id: "aurora-forge-dark".to_string(),
            accent_hex: "#3b82f6".to_string(),
            font_scale_pct: 100,
            layout_preset: "balanced".to_string(),
        }
    }
}

/// Ad-free, focus/battery-aware update preferences (`#261`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatePreferences {
    /// Non-negotiable invariant: RusticOS update UX is strictly ad-free (`true`).
    pub ad_free_guaranteed: bool,
    /// Non-negotiable invariant: sponsored placements or promoted apps are forbidden (`false`).
    pub sponsored_placements_allowed: bool,
    pub timing_window: UpdateTimingWindow,
    /// Upper bound on staging download/write throughput in KiB/s.
    pub bandwidth_cap_kib_per_sec: u32,
    /// Minimum battery percentage required to stage updates while on battery (DC) power.
    pub min_battery_pct_on_dc: u8,
    pub defer_during_focus: bool,
    pub defer_during_low_battery: bool,
    pub defer_on_metered_network: bool,
    pub min_free_reserve_blocks: u64,
    pub appearance_profile: AppearanceProfile,
    /// Paths to user customization files (keybindings, themes, dotfiles) preserved byte-for-byte.
    pub user_customization_paths: Vec<String>,
    /// Explicitly tracks whether optional AI features are enabled (`false` in Clean Edition).
    pub ai_enabled: bool,
}

impl Default for UpdatePreferences {
    fn default() -> Self {
        Self {
            ad_free_guaranteed: true,
            sponsored_placements_allowed: false,
            timing_window: UpdateTimingWindow {
                start_hour_utc: 0,
                end_hour_utc: 23,
                manual_only: false,
            },
            bandwidth_cap_kib_per_sec: 2_048,
            min_battery_pct_on_dc: 35,
            defer_during_focus: true,
            defer_during_low_battery: true,
            defer_on_metered_network: true,
            min_free_reserve_blocks: DEFAULT_MIN_FREE_RESERVE_BLOCKS,
            appearance_profile: AppearanceProfile::default(),
            user_customization_paths: Vec::new(),
            ai_enabled: false,
        }
    }
}

impl UpdatePreferences {
    /// Fail-closed validation ensuring ad-free guarantees, valid timing window, and non-zero caps.
    pub fn validate(&self) -> Result<(), StagedUpdateError> {
        if !self.ad_free_guaranteed || self.sponsored_placements_allowed {
            return Err(StagedUpdateError::AdFreePolicyViolation);
        }
        if self.timing_window.start_hour_utc > 23 || self.timing_window.end_hour_utc > 23 {
            return Err(StagedUpdateError::InvalidPreferences(
                "timing window hours must be in 0..=23".to_string(),
            ));
        }
        if self.bandwidth_cap_kib_per_sec == 0 {
            return Err(StagedUpdateError::InvalidPreferences(
                "bandwidth_cap_kib_per_sec must be > 0".to_string(),
            ));
        }
        if self.min_battery_pct_on_dc > 100 {
            return Err(StagedUpdateError::InvalidPreferences(
                "min_battery_pct_on_dc must be <= 100".to_string(),
            ));
        }
        if self.appearance_profile.theme_id.trim().is_empty()
            || self.appearance_profile.font_scale_pct < 50
            || self.appearance_profile.font_scale_pct > 400
        {
            return Err(StagedUpdateError::InvalidPreferences(
                "invalid appearance profile settings".to_string(),
            ));
        }
        Ok(())
    }
}

/// Active desktop user focus state checked before background update staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FocusState {
    Idle,
    NormalWork,
    PresentationOrMeeting,
    DeepFocus,
    FullscreenApp,
}

impl FocusState {
    /// Returns `true` when background staging should be deferred to avoid interrupting the user.
    pub const fn blocks_background_updates(self) -> bool {
        matches!(
            self,
            Self::PresentationOrMeeting | Self::DeepFocus | Self::FullscreenApp
        )
    }
}

/// Device power and network metering telemetry checked before update staging.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerState {
    pub on_ac_power: bool,
    pub battery_pct: u8,
    pub power_saver_active: bool,
    pub metered_network: bool,
}

/// Concrete reason why a background staged update was deferred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeferralReason {
    FocusSessionActive(FocusState),
    LowBatteryOnDc {
        battery_pct: u8,
        required_pct: u8,
    },
    PowerSaverActive,
    MeteredNetwork,
    OutsideTimingWindow {
        hour_utc: u8,
    },
    ManualTriggerRequired,
    InsufficientDiskSpace {
        required_blocks: u64,
        free_blocks: u64,
    },
}

/// Outcome of focus/battery/window/disk gating evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatingDecision {
    Proceed,
    Defer { reasons: Vec<DeferralReason> },
}

/// Measured idle and foreground responsiveness metrics collected during background staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingResourceReport {
    pub bandwidth_cap_kib_per_sec: u32,
    pub observed_rate_kib_per_sec: u32,
    pub foreground_frame_budget_ms: u32,
    pub observed_foreground_p95_ms: u32,
    pub background_cpu_pct: u8,
    pub staging_blocks_used: u64,
    pub foreground_responsive: bool,
    pub ai_disabled_compatible: bool,
}

/// Deterministic fault injection points for testing `#261` update resilience.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateFaultPoint {
    /// Normal uninterrupted execution.
    None,
    /// Abort partway through staging after creating partial staging artifacts.
    InterruptDuringStaging,
    /// Simulate sudden power loss midway through live activation after recording `Activating`.
    PowerLossDuringActivation,
}

/// Fail-closed errors returned by `#261` staged updates and clean uninstall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StagedUpdateError {
    AdFreePolicyViolation,
    InvalidPreferences(String),
    InsufficientDiskSpace {
        required_blocks: u64,
        free_blocks: u64,
    },
    Deferred(Vec<DeferralReason>),
    NoStagedUpdate,
    CorruptCommitRecord,
    RestartLoopBreakerTripped {
        package_name: String,
        target_version: String,
    },
    SimulatedFault(UpdateFaultPoint),
    CustomizationNotPreserved(String),
    Package(PkgError),
    Filesystem(FsError),
}

impl StagedUpdateError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::AdFreePolicyViolation => "staged_update_ad_free_violation",
            Self::InvalidPreferences(_) => "staged_update_invalid_preferences",
            Self::InsufficientDiskSpace { .. } => "staged_update_insufficient_disk_space",
            Self::Deferred(_) => "staged_update_deferred",
            Self::NoStagedUpdate => "staged_update_none_staged",
            Self::CorruptCommitRecord => "staged_update_corrupt_commit_record",
            Self::RestartLoopBreakerTripped { .. } => "staged_update_restart_loop_breaker_tripped",
            Self::SimulatedFault(_) => "staged_update_simulated_fault",
            Self::CustomizationNotPreserved(_) => "staged_update_customization_not_preserved",
            Self::Package(_) => "staged_update_package_error",
            Self::Filesystem(_) => "staged_update_filesystem_error",
        }
    }
}

impl From<PkgError> for StagedUpdateError {
    fn from(err: PkgError) -> Self {
        Self::Package(err)
    }
}

impl From<FsError> for StagedUpdateError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}
