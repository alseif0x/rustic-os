// SPDX-License-Identifier: Apache-2.0
//! Disposable Ghost Apps (`#270`) over isolated `RusticFs<D>` Copy-on-Write branches.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, `ADR-0009`):
//! - Honestly classifies native, WASI, and foreign packages (`LinuxAppDomain`,
//!   `WindowsAppDomain`, `MacOsAppDomain`, `AndroidAppDomain`, `IosAppDomain`) with explicit
//!   [`BackendMaturity`] (`Verified`, `Experimental`, `Unavailable`). Never claims unconfined
//!   native execution of foreign binaries and ALWAYS flags
//!   `cow_alone_is_not_process_isolation: true`.
//! - Refuses launch fail-closed ([`GhostError::IsolationUnavailable`]) whenever required
//!   process/VM isolation is unavailable or a package is unsupported, returning a structured
//!   [`CompatibilityReport`] without spawning any process or leaking CoW branches.
//! - Routes ONLY an explicitly granted single document ([`GhostDocumentGrant`]) into the
//!   disposable CoW layer, enforces strict storage/network/device/background-process quotas,
//!   blocks out-of-scope writes ([`GhostError::OutOfScopeWriteDenied`]) and background/startup
//!   persistence ([`GhostError::BackgroundPersistenceDenied`]).
//! - Strictly separates [`GhostSession::export_selected_output`] (copies ONLY one approved file,
//!   leaving the app uninstalled) from [`GhostSession::promote_to_installed`] (requires FRESH
//!   installation permissions; NEVER reuses temporary trial grants).
//! - Guarantees complete cleanup after normal close, crash, timeout, or abrupt reboot, leaving
//!   live installed inventory and startup entries byte-identical to pre-session state.

mod classifier;
mod fs_ops;
mod session;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_pkg::PkgError;
use rustic_rusticfs::{BranchId, Error as FsError};

pub use classifier::{
    BackendAvailability, BackendClassifier, BackendMaturity, CompatibilityReport, ExecutionBackend,
    PackageClassificationInput, PackageFormat,
};
pub use fs_ops::{LiveStateBaseline, capture_live_baseline, reconcile_ghost_after_reboot};
pub use session::{
    ExportResult, GhostHandle, GhostIsolationRuntime, GhostMount, GhostPromotionResult,
    GhostSession, StartupRegistrationAttempt,
};

/// Stable versioned schema identifier for `#270` Ghost Apps compatibility & cleanup reports.
pub const GHOST_APPS_SCHEMA_VERSION: &str = "continuum-ghost-apps-v1";

/// Default writable CoW base scope for disposable Ghost App sessions.
pub const DEFAULT_GHOST_ROOT: &str = "/var/ghost";

/// Default startup registrations directory monitored for byte-identical preservation.
pub const STARTUP_ENTRIES_DIR: &str = "/etc/startup";

/// Resource and isolation quotas constraining a disposable [`GhostSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostQuotas {
    pub max_storage_bytes: u64,
    pub allow_network: bool,
    pub permitted_devices: Vec<String>,
    pub allow_background_processes: bool,
    pub max_descendant_processes: u32,
    pub max_open_handles: u32,
    pub max_lifetime_ticks: u64,
}

impl Default for GhostQuotas {
    fn default() -> Self {
        Self {
            max_storage_bytes: 16 * 1024 * 1024,
            allow_network: false,
            permitted_devices: Vec::new(),
            allow_background_processes: false,
            max_descendant_processes: 8,
            max_open_handles: 32,
            max_lifetime_ticks: 300_000,
        }
    }
}

/// Explicit single-document grant routed into one disposable [`GhostSession`].
///
/// Always marked `temporary_trial_grant: true` and strictly scoped to a single concrete
/// document path so the Ghost App cannot browse unrelated files or escalate to install rights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostDocumentGrant {
    pub grant_id: u64,
    pub document_path: String,
    pub read_only_input: bool,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub temporary_trial_grant: bool,
}

/// Explicit user approval to copy ONE selected output file from a Ghost session to a live
/// user destination while leaving the Ghost App completely uninstalled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportApproval {
    pub approval_id: u64,
    pub source_in_session: String,
    pub destination_path: String,
    pub expected_sha256: [u8; 32],
    pub hardware_confirmed: bool,
    pub expires_tick: u64,
}

/// Fresh installation permission grant required exclusively by
/// [`GhostSession::promote_to_installed`].
///
/// MUST NEVER reuse a [`GhostDocumentGrant`] or any temporary trial grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshInstallGrant {
    pub grant_id: u64,
    pub expected_package_sha256: [u8; 32],
    pub freshly_issued_for_install: bool,
    pub reuses_temporary_trial_grant: bool,
    pub hardware_confirmed: bool,
    pub issued_tick: u64,
    pub expires_tick: u64,
    pub approved_permissions: Vec<String>,
}

/// Reason a disposable [`GhostSession`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminationReason {
    NormalClose,
    AppCrash,
    Timeout,
    OperatorAbort,
}

impl TerminationReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NormalClose => "normal_close",
            Self::AppCrash => "app_crash",
            Self::Timeout => "timeout",
            Self::OperatorAbort => "operator_abort",
        }
    }
}

/// Deterministic cleanup report returned by [`GhostSession::cleanup_after_termination`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GhostCleanupReport {
    pub schema_version: String,
    pub session_id: u64,
    pub branch_id: BranchId,
    pub reason: TerminationReason,
    pub terminated_descendants: Vec<u64>,
    pub unmounted_mounts: Vec<String>,
    pub closed_handles: Vec<u64>,
    pub blocked_startup_attempts: usize,
    pub reclaimed_blocks: u64,
    pub live_inventory_identical: bool,
    pub startup_entries_identical: bool,
    pub fsck_clean: bool,
}

/// Post-reboot reconciliation report returned by [`reconcile_ghost_after_reboot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebootReconcileReport {
    pub schema_version: String,
    pub reclaimed_branch_ids: Vec<BranchId>,
    pub live_inventory_identical: bool,
    pub startup_entries_identical: bool,
    pub fsck_clean: bool,
}

/// Fail-closed isolation, scope, persistence, export, and promotion errors for `#270`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GhostError {
    /// Required isolation backend is absent or the package is unsupported; zero launch occurred.
    IsolationUnavailable(Box<CompatibilityReport>),
    /// Ghost App attempted to write outside its disposable CoW session scope.
    OutOfScopeWriteDenied { path: String },
    /// Ghost App attempted to read a file outside its single-document grant and session scope.
    OutOfScopeReadDenied { path: String },
    /// Ghost App attempted to register a persistent background job, daemon, or startup entry.
    BackgroundPersistenceDenied { entry: String },
    /// Temporary or stale trial grant cannot be reused to install a Ghost App permanently.
    StaleTrialGrantForbidden,
    /// Permanent promotion requires fresh, hardware-confirmed installation permissions.
    FreshInstallPermissionsRequired,
    /// Export approval was invalid, expired, unconfirmed, or targeted a forbidden path.
    ExportDestinationDenied { reason: String },
    /// Single-document grant was invalid, wildcarded, expired, or non-temporary.
    InvalidGrant(String),
    /// Quotas invalid (zero storage/lifetime or physical device passthrough requested).
    InvalidQuotas(String),
    /// Forbidden `/vault`, credential, or secret path referenced.
    ExcludedPathForbidden(String),
    /// Coarse `ADR-0002` permission tier token rejected.
    CoarseTierForbidden,
    /// Storage, descendant, handle, or lifetime quota exceeded.
    QuotaExceeded,
    /// Session has already been closed, promoted, or cleaned up.
    SessionNotActive,
    /// Underlying `rustic_pkg` error during promotion.
    Package(PkgError),
    /// Underlying `RusticFs` error.
    Filesystem(FsError),
}

impl GhostError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::IsolationUnavailable(_) => "ghost_isolation_unavailable",
            Self::OutOfScopeWriteDenied { .. } => "ghost_out_of_scope_write_denied",
            Self::OutOfScopeReadDenied { .. } => "ghost_out_of_scope_read_denied",
            Self::BackgroundPersistenceDenied { .. } => "ghost_background_persistence_denied",
            Self::StaleTrialGrantForbidden => "ghost_stale_trial_grant_forbidden",
            Self::FreshInstallPermissionsRequired => "ghost_fresh_install_permissions_required",
            Self::ExportDestinationDenied { .. } => "ghost_export_destination_denied",
            Self::InvalidGrant(_) => "ghost_invalid_grant",
            Self::InvalidQuotas(_) => "ghost_invalid_quotas",
            Self::ExcludedPathForbidden(_) => "ghost_excluded_path_forbidden",
            Self::CoarseTierForbidden => "ghost_coarse_tier_forbidden",
            Self::QuotaExceeded => "ghost_quota_exceeded",
            Self::SessionNotActive => "ghost_session_not_active",
            Self::Package(_) => "ghost_package_error",
            Self::Filesystem(_) => "ghost_filesystem_error",
        }
    }
}

impl From<PkgError> for GhostError {
    fn from(err: PkgError) -> Self {
        Self::Package(err)
    }
}
