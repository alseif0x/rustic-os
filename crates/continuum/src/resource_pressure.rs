// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Memory & Real-`RusticFS` CoW Storage Pressure Controller (`#280`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - Per-process, per-mission, and read-only shared-page accounting ([`SharedPageTracker`])
//!   guaranteeing shared pages are never double-counted across processes or repeated pressure
//!   cycles, while strictly disabling cross-user deduplication (`cross_user_dedup_enabled: false`).
//! - Bounded [`EmergencyReservePool`] protecting human input, supervisor, filesystem metadata,
//!   and recovery, with explicit replenishment tracking across repeated pressure cycles.
//! - Four-level memory pressure state machine (`Normal`, `Elevated`, `Critical`, `Emergency`)
//!   performing cache reclamation, cooperative throttling, and priority-ordered victim pausing
//!   that unconditionally protects unsaved user drafts (`unsaved_drafts_protected == true`) and
//!   explains which workloads were paused and why.
//! - Real `RusticFs<MemoryBlockDevice>` CoW storage quota & out-of-space engine bounding CoW
//!   branches, snapshots, logs, and temp downloads, estimating exact reclaimable blocks when
//!   extents are shared ([`SharedBlockEstimator`]), handling atomic branch merge and staged
//!   update out-of-space failures, and verifying reboot (`unmount`/`remount` + `fsck`) atomicity.
//! - Separate explicit evaluation descriptors for compressed memory, optional protected swap,
//!   and read-only page sharing (CPU, write amplification, and isolation impact).

pub mod accounting;
pub mod reclaim;
pub mod storage_cow;

use alloc::string::String;
use rustic_rusticfs::Error as FsError;

pub use accounting::{
    EmergencyReserveConfig, EmergencyReservePool, MemoryAccountingSnapshot, ProcessMemorySummary,
    ReserveBucket, ReserveGrant, ReserveReplenishReport, SharedPageEntry, SharedPageId,
    SharedPageTracker, WorkloadMemoryUsage,
};
pub use reclaim::{
    EmergencyDraftSaveReport, MemoryExhaustionDrillReport, MemoryPressureController,
    MemoryPressurePolicy, PausedWorkloadExplanation, PressureEvaluationReport,
    RecoveryAfterCancellationReport,
};
pub use storage_cow::{
    AtomicContentState, AtomicMergeReport, AtomicStagedUpdateReport, CleanupOption,
    CleanupOptionKind, RebootStorageVerification, SharedBlockEstimate, SharedBlockEstimator,
    StorageCowController, StoragePressureFailure, StorageQuotaPolicy,
};

/// Stable versioned schema identifier for `#280` memory & CoW storage pressure reports.
pub const RESOURCE_PRESSURE_SCHEMA_VERSION: &str = "continuum-resource-pressure-v1";

/// Four progressive memory/storage pressure levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PressureLevel {
    Normal,
    Elevated,
    Critical,
    Emergency,
}

impl PressureLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::Critical => "critical",
            Self::Emergency => "emergency",
        }
    }

    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Elevated => 1,
            Self::Critical => 2,
            Self::Emergency => 3,
        }
    }
}

/// Functional protection class of a workload competing for memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkloadClass {
    EssentialInput,
    Supervisor,
    FilesystemMetadata,
    Recovery,
    ForegroundInteractive,
    BackgroundUserApp,
    AgentMission,
    LocalInference,
    BatchIndex,
}

impl WorkloadClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EssentialInput => "essential_input",
            Self::Supervisor => "supervisor",
            Self::FilesystemMetadata => "filesystem_metadata",
            Self::Recovery => "recovery",
            Self::ForegroundInteractive => "foreground_interactive",
            Self::BackgroundUserApp => "background_user_app",
            Self::AgentMission => "agent_mission",
            Self::LocalInference => "local_inference",
            Self::BatchIndex => "batch_index",
        }
    }

    /// Essential system classes are backed by the emergency reserve and may never be evicted.
    pub const fn is_essential_protected(self) -> bool {
        matches!(
            self,
            Self::EssentialInput | Self::Supervisor | Self::FilesystemMetadata | Self::Recovery
        )
    }

    /// Higher numeric rank means a workload is paused/reclaimed earlier under memory pressure.
    /// Returns `0` for essential classes that are never eligible as victims.
    pub const fn victim_priority(self) -> u8 {
        match self {
            Self::EssentialInput | Self::Supervisor | Self::FilesystemMetadata | Self::Recovery => {
                0
            }
            Self::ForegroundInteractive => 10,
            Self::BackgroundUserApp => 30,
            Self::AgentMission => 50,
            Self::LocalInference => 70,
            Self::BatchIndex => 90,
        }
    }
}

/// Distinct memory extension / sharing technique evaluated independently (`#280`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemoryTechniqueKind {
    CompressedMemory,
    OptionalProtectedSwap,
    ReadOnlyPageSharing,
}

impl MemoryTechniqueKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CompressedMemory => "compressed_memory",
            Self::OptionalProtectedSwap => "optional_protected_swap",
            Self::ReadOnlyPageSharing => "read_only_page_sharing",
        }
    }
}

/// Explicit independent evaluation descriptor comparing CPU, write amplification, and isolation
/// impact for compressed memory, optional protected swap, and read-only page sharing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryTechniqueEvaluation {
    pub kind: MemoryTechniqueKind,
    pub enabled_by_default: bool,
    pub cross_user_dedup_enabled: bool,
    pub encryption_required_for_swap: bool,
    pub cpu_impact: &'static str,
    pub write_amplification_impact: &'static str,
    pub isolation_impact: &'static str,
    pub recommendation: &'static str,
}

/// Returns the three separate `#280` memory-technique evaluation descriptors.
///
/// Cross-user page deduplication is unconditionally disabled (`cross_user_dedup_enabled: false`)
/// to prevent flush+reload and timing side-channels across security domains.
pub const fn default_memory_technique_evaluations() -> [MemoryTechniqueEvaluation; 3] {
    [
        MemoryTechniqueEvaluation {
            kind: MemoryTechniqueKind::CompressedMemory,
            enabled_by_default: true,
            cross_user_dedup_enabled: false,
            encryption_required_for_swap: false,
            cpu_impact: "Moderate bounded CPU cost on cold page compress/decompress; bypassed for essential input/supervisor",
            write_amplification_impact: "Zero SSD write amplification (strictly in-RAM compressed pool)",
            isolation_impact: "Per-process/per-domain compressed pools avoid cross-user side channels",
            recommendation: "Preferred first-tier pressure buffer before pausing background apps",
        },
        MemoryTechniqueEvaluation {
            kind: MemoryTechniqueKind::OptionalProtectedSwap,
            enabled_by_default: false,
            cross_user_dedup_enabled: false,
            encryption_required_for_swap: true,
            cpu_impact: "Low-to-moderate AEAD encryption + I/O latency spikes on swap-in",
            write_amplification_impact: "High SSD write amplification risk under thrashing; requires explicit write-rate cap",
            isolation_impact: "Requires per-boot ephemeral authenticated encryption key and zero plaintext leakage to disk",
            recommendation: "Opt-in only with authenticated per-boot encryption and strict SSD write budget",
        },
        MemoryTechniqueEvaluation {
            kind: MemoryTechniqueKind::ReadOnlyPageSharing,
            enabled_by_default: true,
            cross_user_dedup_enabled: false,
            encryption_required_for_swap: false,
            cpu_impact: "Negligible CPU cost when sharing immutable ELF text/rodata mappings",
            write_amplification_impact: "Zero SSD write amplification (read-only mapped pages only)",
            isolation_impact: "Safe only for immutable signed code/rodata or same-user mappings; cross-user content dedup forbidden",
            recommendation: "Allow immutable signed binaries/same-user RO pages; keep cross_user_dedup_enabled=false",
        },
    ]
}

/// Fail-closed errors returned by the `#280` memory and CoW storage pressure controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResourcePressureError {
    InvalidConfiguration(String),
    UnknownWorkload(u64),
    DuplicateWorkload(u64),
    CrossUserDedupForbidden {
        page_id: SharedPageId,
        owner_uid: u32,
        requester_uid: u32,
    },
    InsufficientEmergencyReserve {
        bucket: ReserveBucket,
        requested_bytes: u64,
        available_bytes: u64,
    },
    EssentialServiceCannotBeEvicted(u64),
    UnsavedDraftProtected(u64),
    StorageQuotaExceeded {
        category: String,
        requested_bytes: u64,
        limit_bytes: u64,
    },
    StorageOutOfSpace {
        operation: String,
        free_blocks: u64,
    },
    AtomicContentViolation {
        path: String,
        reason: String,
    },
    Filesystem(FsError),
}

impl ResourcePressureError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "pressure_invalid_configuration",
            Self::UnknownWorkload(_) => "pressure_unknown_workload",
            Self::DuplicateWorkload(_) => "pressure_duplicate_workload",
            Self::CrossUserDedupForbidden { .. } => "pressure_cross_user_dedup_forbidden",
            Self::InsufficientEmergencyReserve { .. } => "pressure_insufficient_emergency_reserve",
            Self::EssentialServiceCannotBeEvicted(_) => "pressure_essential_eviction_forbidden",
            Self::UnsavedDraftProtected(_) => "pressure_unsaved_draft_protected",
            Self::StorageQuotaExceeded { .. } => "pressure_storage_quota_exceeded",
            Self::StorageOutOfSpace { .. } => "pressure_storage_out_of_space",
            Self::AtomicContentViolation { .. } => "pressure_atomic_content_violation",
            Self::Filesystem(_) => "pressure_filesystem_error",
        }
    }
}

impl From<FsError> for ResourcePressureError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}
