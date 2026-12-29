// SPDX-License-Identifier: Apache-2.0
//! Unified Copy-on-Write Change Preview Engine (`#257`) over real `RusticFs<D>` branches.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, `ADR-0008`, `ADR-0009`):
//! - Models `Install`, `Upgrade`, `Remove`, `ConfigEdit`, and `ModelLoad` under one versioned
//!   [`ChangePlan`] (`continuum-trial-v1`) with deterministic dependency solving, provenance,
//!   affected services, resource estimates, restart requirements, and rollback coverage.
//! - Tags EVERY prediction with an explicit epistemic [`PredictionBasis`] (`Measured`,
//!   `Estimated`, `Unknown`) and [`EvidenceDomain`] (`HostFixture`, `BootedQemuGuest`,
//!   `DisposableVm`, `UntestedPhysicalHardware`) so estimates are never misrepresented as
//!   measurements.
//! - Materializes candidate state strictly inside a disposable `RusticFs<D>` CoW branch
//!   (`branch_create` / isolated writes / before-vs-after inventory & startup-probe diff /
//!   `reclaim` or exact-digest `promote`), preserving `live_unchanged == true` and
//!   `external_dispatches == 0` throughout preview.
//! - Gates system-level changes (`/boot`, `/lib/modules`, `/etc/sys`, `/etc/kernel`, or
//!   `RestartScope::SystemReboot`) fail-closed behind a validated disposable-VM escalation
//!   receipt ([`TrialError::SystemEscalationRequiresValidatedVm`]).

mod fs_ops;
mod session;
mod solver;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_pkg::{DistributionChannel, PkgError};
use rustic_rusticfs::{BranchId, Conflict, Error as FsError};

pub use fs_ops::{
    InventoryDiff, InventoryDiffEntry, InventoryDiffKind, StartupProbeDiff, StartupProbeEntry,
    StartupProbeReport, is_system_level_path,
};
pub use session::{
    TrialPreviewReport, TrialPromotionApproval, TrialPromotionReport, TrialReclaimReport,
    TrialSession,
};
pub use solver::{
    ChangePlanBuilder, DependencyConstraint, DependencyNode, DependencyResolution,
    compute_change_plan_digest, solve_dependency_graph,
};

/// Stable versioned schema identifier for unified `#257` CoW Change Preview plans and reports.
pub const TRIAL_SCHEMA_VERSION: &str = "continuum-trial-v1";

/// Maximum file bytes materialized or hashed per path during a trial preview (16 MiB).
pub const MAX_TRIAL_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum directory entries walked when building before/after trial inventories.
pub const MAX_TRIAL_INVENTORY_ENTRIES: usize = 8_192;

/// Unified kind of change represented by a [`ChangePlan`] (`#257`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChangeKind {
    Install,
    Upgrade,
    Remove,
    ConfigEdit,
    ModelLoad,
}

impl ChangeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Upgrade => "upgrade",
            Self::Remove => "remove",
            Self::ConfigEdit => "config_edit",
            Self::ModelLoad => "model_load",
        }
    }
}

/// Degree of rollback protection available for a planned change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RollbackCoverage {
    /// Complete O(1) `RusticFS` CoW branch/snapshot rollback covers all local state.
    FullCow,
    /// Package/config state is CoW-reversible while user data mutations need separate review.
    PartialUserDataOnly,
    /// External, firmware, or uncaptured state requires manual recovery procedures.
    ManualRequired,
}

impl RollbackCoverage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullCow => "full_cow",
            Self::PartialUserDataOnly => "partial_user_data_only",
            Self::ManualRequired => "manual_required",
        }
    }
}

/// Mandatory epistemic certainty tag attached to every prediction in `#257`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PredictionBasis {
    /// Directly observed on a live CoW branch, filesystem stat, or executed probe.
    Measured,
    /// Derived from static manifests, archive metadata, or bounded heuristics.
    Estimated,
    /// Insufficient evidence to predict reliably; must never be presented as measured.
    Unknown,
}

impl PredictionBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Estimated => "estimated",
            Self::Unknown => "unknown",
        }
    }
}

/// Explicit evidence domain identifying where measurements or validations were gathered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceDomain {
    /// Host-side deterministic fixture over in-memory `RusticFs<MemoryBlockDevice>`.
    HostFixture,
    /// Executed inside a booted UEFI QEMU RusticOS guest image.
    BootedQemuGuest,
    /// Executed inside a validated disposable VM isolation boundary.
    DisposableVm,
    /// Target physical hardware has NOT been tested; must be disclosed honestly.
    UntestedPhysicalHardware,
}

impl EvidenceDomain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostFixture => "host_fixture",
            Self::BootedQemuGuest => "booted_qemu_guest",
            Self::DisposableVm => "disposable_vm",
            Self::UntestedPhysicalHardware => "untested_physical_hardware",
        }
    }
}

/// Typed prediction carrying explicit epistemic certainty ([`PredictionBasis`]) and
/// [`EvidenceDomain`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PredictedMetric<T> {
    pub value: Option<T>,
    pub basis: PredictionBasis,
    pub domain: EvidenceDomain,
    pub detail: String,
}

impl<T> PredictedMetric<T> {
    pub fn measured(value: T, domain: EvidenceDomain, detail: impl Into<String>) -> Self {
        Self {
            value: Some(value),
            basis: PredictionBasis::Measured,
            domain,
            detail: detail.into(),
        }
    }

    pub fn estimated(value: T, domain: EvidenceDomain, detail: impl Into<String>) -> Self {
        Self {
            value: Some(value),
            basis: PredictionBasis::Estimated,
            domain,
            detail: detail.into(),
        }
    }

    pub fn unknown(domain: EvidenceDomain, detail: impl Into<String>) -> Self {
        Self {
            value: None,
            basis: PredictionBasis::Unknown,
            domain,
            detail: detail.into(),
        }
    }
}

/// Cryptographic and channel provenance for a package or artifact inside a [`ChangePlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageProvenance {
    pub signer_pubkey: [u8; 32],
    pub channel: DistributionChannel,
    pub source_identity: String,
    pub publisher_id: Option<String>,
    pub dna_sha256: Option<[u8; 32]>,
}

/// Impact classification for an affected system or user service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceImpactKind {
    NoImpact,
    ReloadConfig,
    RestartRequired,
    StopDuringChange,
}

impl ServiceImpactKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoImpact => "no_impact",
            Self::ReloadConfig => "reload_config",
            Self::RestartRequired => "restart_required",
            Self::StopDuringChange => "stop_during_change",
        }
    }
}

/// Predicted service impact with explicit epistemic basis and evidence domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffectedService {
    pub name: String,
    pub impact: ServiceImpactKind,
    pub basis: PredictionBasis,
    pub domain: EvidenceDomain,
    pub reason: String,
}

/// Scope of restart needed for a planned change to take full effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestartScope {
    None,
    AppOnly,
    ServiceOnly,
    SystemReboot,
}

impl RestartScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AppOnly => "app_only",
            Self::ServiceOnly => "service_only",
            Self::SystemReboot => "system_reboot",
        }
    }
}

/// Restart requirement prediction with explicit epistemic tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartRequirement {
    pub required: bool,
    pub scope: RestartScope,
    pub basis: PredictionBasis,
    pub domain: EvidenceDomain,
    pub reason: String,
}

/// Concrete local file or package operation executed inside the disposable CoW branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedAction {
    /// Creates or replaces a regular file inside the branch scope.
    WriteFile {
        path: String,
        bytes: Vec<u8>,
        executable: bool,
    },
    /// Deletes a regular file inside the branch scope.
    DeleteFile { path: String },
    /// Updates or inserts a `key=value` configuration entry inside a text config file.
    ConfigEdit {
        path: String,
        key: String,
        value: String,
    },
    /// Verifies and applies a signed `RUSTPKG2` archive strictly inside the CoW branch.
    InstallPackageV2 {
        pkg_bytes: Vec<u8>,
        trusted_pubkeys: Vec<[u8; 32]>,
    },
    /// Removes package-owned files and receipts strictly inside the CoW branch.
    RemovePackageFiles {
        package_name: String,
        paths: Vec<String>,
    },
    /// Stages a local model manifest and weight fixture inside the CoW branch.
    LoadModelArtifact {
        manifest_path: String,
        manifest_bytes: Vec<u8>,
        weights_path: String,
        weights_bytes: Vec<u8>,
        estimated_ram_kib: u64,
    },
}

/// Validated disposable-VM escalation receipt required before staging system-level changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedVmEscalation {
    pub vm_receipt_id: u64,
    pub plan_digest: [u8; 32],
    pub evidence_domain: EvidenceDomain,
    pub validated: bool,
    pub summary: String,
}

/// Unified versioned plan (`continuum-trial-v1`) describing a change before execution (`#257`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePlan {
    pub schema_version: String,
    pub plan_id: u64,
    pub kind: ChangeKind,
    pub target_name: String,
    pub scope: String,
    pub provenance: Option<PackageProvenance>,
    pub dependencies: Vec<DependencyNode>,
    pub resolved_order: Vec<String>,
    pub affected_services: Vec<AffectedService>,
    pub disk_estimate_bytes: PredictedMetric<i64>,
    pub memory_estimate_kib: PredictedMetric<u64>,
    pub restart_requirement: RestartRequirement,
    pub rollback_coverage: RollbackCoverage,
    pub rollback_basis: PredictionBasis,
    pub evidence_domain: EvidenceDomain,
    pub requires_system_escalation: bool,
    pub actions: Vec<PlannedAction>,
    pub plan_digest: [u8; 32],
}

/// Fingerprint of a single regular file captured in before/after trial inventories.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub size: u64,
    pub generation: u64,
    pub sha256: [u8; 32],
}

/// Snapshot of regular files inside a trial scope on a `RusticFs` tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeInventory {
    pub scope: String,
    pub files: BTreeMap<String, FileFingerprint>,
    pub tree_digest: [u8; 32],
}

/// Fail-closed validation, dependency, isolation, escalation, and promotion errors for `#257`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrialError {
    InvalidPlan(String),
    PlanDigestMismatch,
    InvalidScope,
    CoarseTierForbidden,
    ForbiddenPath(String),
    PathOutsideScope(String),
    SystemEscalationRequiresValidatedVm,
    MissingDependency(String),
    VersionConflict(String),
    DependencyCycle(Vec<String>),
    ExternalSideEffectForbidden,
    PreviewDigestMismatch,
    ApprovalExpired,
    HardwareConfirmationRequired,
    MergeConflicts(Vec<Conflict>),
    BranchHeadMoved { generation: u64 },
    QuotaExceeded,
    BranchAlreadyClosed(BranchId),
    Package(PkgError),
    Filesystem(FsError),
}

impl TrialError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPlan(_) => "trial_invalid_plan",
            Self::PlanDigestMismatch => "trial_plan_digest_mismatch",
            Self::InvalidScope => "trial_invalid_scope",
            Self::CoarseTierForbidden => "trial_coarse_tier_forbidden",
            Self::ForbiddenPath(_) => "trial_forbidden_path",
            Self::PathOutsideScope(_) => "trial_path_outside_scope",
            Self::SystemEscalationRequiresValidatedVm => "trial_system_escalation_requires_vm",
            Self::MissingDependency(_) => "trial_missing_dependency",
            Self::VersionConflict(_) => "trial_version_conflict",
            Self::DependencyCycle(_) => "trial_dependency_cycle",
            Self::ExternalSideEffectForbidden => "trial_external_side_effect_forbidden",
            Self::PreviewDigestMismatch => "trial_preview_digest_mismatch",
            Self::ApprovalExpired => "trial_approval_expired",
            Self::HardwareConfirmationRequired => "trial_hardware_confirmation_required",
            Self::MergeConflicts(_) => "trial_merge_conflicts",
            Self::BranchHeadMoved { .. } => "trial_branch_head_moved",
            Self::QuotaExceeded => "trial_quota_exceeded",
            Self::BranchAlreadyClosed(_) => "trial_branch_already_closed",
            Self::Package(_) => "trial_package_error",
            Self::Filesystem(_) => "trial_filesystem_error",
        }
    }
}

impl From<PkgError> for TrialError {
    fn from(err: PkgError) -> Self {
        Self::Package(err)
    }
}
