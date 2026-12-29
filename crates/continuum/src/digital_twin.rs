// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Sanitized Digital Twin for Diagnostics,
//! Hardware-Change Triage, and Disposable Guest Reproduction (`#339`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition 0% AI):
//! - **Allowlisted, timestamped host snapshots (`rustic-digital-twin-snapshot-v1`):**
//!   Only explicitly allowlisted operational fields (build ID, generic PCI/device classes,
//!   firmware constraints, driver versions, package graph, allowlisted settings, resource
//!   measurements, and service health) enter a snapshot, each tagged with explicit
//!   [`EvidenceSource`] and [`UncertaintyNote`].
//! - **Fail-closed sanitization with local pre-export review:** Credentials, secrets,
//!   unique hardware/machine identifiers (serials, MACs, SMBIOS UUIDs, machine-ids),
//!   personal user paths (`/home/<user>`, `/Users/...`, `C:\Users\...`), `/vault` paths,
//!   raw diagnostic logs, and raw user documents are stripped or substituted with synthetic
//!   fixture placeholders (`synthetic_data_used == true`). Every [`ExportPreview`] and
//!   [`ReproBundle`] carries an explicit [`ResidualIdentificationRisk`] disclosure.
//! - **Honest 4-class finding taxonomy:** Every finding is explicitly labeled as
//!   [`FindingClass::Observed`], [`FindingClass::Simulated`], [`FindingClass::Inferred`],
//!   or [`FindingClass::Unknown`]. Physical hardware domains that a disposable guest
//!   cannot validate (PCIe slot topology/bifurcation, PSU power/cabling, UEFI/ACPI BAR
//!   allocation, and physical display EDID/port routing) are always flagged
//!   `FindingClass::Unknown` with `guest_cannot_validate == true`.
//! - **Automatic invalidation & complete lifecycle deletion:** Changing any relevant
//!   host component automatically marks derived predictions and bundles
//!   [`PredictionValidity::Invalidated`] and refuses them as fresh evidence until rerun.
//!   Deleting a snapshot permanently removes the snapshot and 100% of its derived
//!   previews, diffs, predictions, and bundles (`remaining_derived_artifacts == 0`).

pub mod bundle;
pub mod repro;
pub mod snapshot;

use alloc::format;
use alloc::string::String;
use core::fmt;

pub use bundle::{
    DeletionReport, DigitalTwinStore, InvalidationReport, PredictionValidity, ReproBundle,
    RerunInstruction, StoredPrediction,
};
pub use repro::{
    BaselineDiffEntry, ChangeEvaluationReport, ConfigMismatch, DigitalTwinEngine,
    DisposableGuestProfile, DisposableGuestRun, FindingClassCounts, KnownGoodBaseline,
    ProposedChange, ServiceRegressionReport,
};
pub use snapshot::{
    AllowlistedSettingEntry, DeviceClassEntry, DigitalTwinSnapshot, DriverVersionEntry,
    ExportPreview, FirmwareConstraintEntry, PackageGraphEntry, RawHostInput, RedactionReason,
    RedactionRecord, ResidualIdentificationRisk, ResourceMeasurementEntry, ServiceHealthEntry,
    SnapshotSanitizer, audit_leaked_markers,
};

/// Stable versioned schema identifier for `#339` sanitized digital twin snapshots.
pub const DIGITAL_TWIN_SNAPSHOT_SCHEMA: &str = "rustic-digital-twin-snapshot-v1";

/// Stable versioned schema identifier for `#339` reproducible diagnostic bundles.
pub const DIGITAL_TWIN_BUNDLE_SCHEMA: &str = "rustic-digital-twin-bundle-v1";

/// Maximum number of entries per allowlisted snapshot section.
pub const MAX_SNAPSHOT_ENTRIES: usize = 256;

/// Maximum number of findings recorded in a single evaluation or bundle.
pub const MAX_FINDINGS_PER_REPORT: usize = 128;

/// Maximum UTF-8 bytes allowed in a single sanitized allowlisted field value.
pub const MAX_SANITIZED_FIELD_LEN: usize = 256;

/// Origin of evidence backing a snapshot field or diagnostic finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceSource {
    /// Directly observed from allowlisted host hardware/OS inventory.
    HostInventoryProbe,
    /// Read from allowlisted UEFI/ACPI firmware capability descriptors.
    FirmwareTableAllowlist,
    /// Read from the local signed package ledger.
    PackageLedger,
    /// Sampled from service supervision health status.
    ServiceHealthProbe,
    /// Read from host memory/CPU/storage telemetry counters.
    ResourceTelemetry,
    /// Executed inside a disposable clean guest fixture.
    DisposableGuestFixture,
    /// Substituted with synthetic non-identifying fixture data during sanitization.
    SyntheticSubstitution,
    /// Derived from a reference known-good service configuration baseline.
    KnownGoodBaseline,
    /// Analytical rule derived from static dependency or hardware topology limits.
    StaticTopologyRule,
}

impl EvidenceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostInventoryProbe => "host_inventory_probe",
            Self::FirmwareTableAllowlist => "firmware_table_allowlist",
            Self::PackageLedger => "package_ledger",
            Self::ServiceHealthProbe => "service_health_probe",
            Self::ResourceTelemetry => "resource_telemetry",
            Self::DisposableGuestFixture => "disposable_guest_fixture",
            Self::SyntheticSubstitution => "synthetic_substitution",
            Self::KnownGoodBaseline => "known_good_baseline",
            Self::StaticTopologyRule => "static_topology_rule",
        }
    }
}

impl fmt::Display for EvidenceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit uncertainty and coverage boundary disclosure attached to every snapshot
/// entry and every diagnostic finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncertaintyNote {
    /// Human-readable statement of precision, coverage limits, or assumptions.
    pub detail: String,
    /// `true` when physical/host-only behavior remains unobserved by the digital twin.
    pub host_only_unobserved: bool,
    /// `true` when raw host input was replaced with synthetic fixture data.
    pub synthetic_substituted: bool,
}

impl UncertaintyNote {
    pub fn observed(detail: &str) -> Self {
        Self {
            detail: String::from(detail),
            host_only_unobserved: false,
            synthetic_substituted: false,
        }
    }

    pub fn host_unobserved(detail: &str) -> Self {
        Self {
            detail: String::from(detail),
            host_only_unobserved: true,
            synthetic_substituted: false,
        }
    }

    pub fn synthetic(detail: &str) -> Self {
        Self {
            detail: String::from(detail),
            host_only_unobserved: false,
            synthetic_substituted: true,
        }
    }
}

/// Strict 4-way epistemic classification for every digital twin finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingClass {
    /// Directly observed from the allowlisted host snapshot or verified baseline.
    Observed,
    /// Executed and verified inside an isolated disposable clean guest fixture.
    Simulated,
    /// Analytically inferred from versions, dependencies, or resource bounds without execution.
    Inferred,
    /// Cannot be validated in a disposable guest (physical hardware/firmware/power/display).
    Unknown,
}

impl FindingClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Simulated => "simulated",
            Self::Inferred => "inferred",
            Self::Unknown => "unknown",
        }
    }

    pub const fn is_unknown(self) -> bool {
        matches!(self, Self::Unknown)
    }
}

impl fmt::Display for FindingClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Host baseline component families tracked for automatic prediction invalidation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ComponentKind {
    DriverVersion,
    FirmwareConstraint,
    PackageVersion,
    DeviceClass,
    AllowlistedSetting,
    ServiceHealth,
}

impl ComponentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DriverVersion => "driver_version",
            Self::FirmwareConstraint => "firmware_constraint",
            Self::PackageVersion => "package_version",
            Self::DeviceClass => "device_class",
            Self::AllowlistedSetting => "allowlisted_setting",
            Self::ServiceHealth => "service_health",
        }
    }
}

impl fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single structured finding produced by a digital twin evaluation or regression repro.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwinFinding {
    pub finding_id: String,
    pub category: String,
    pub summary: String,
    pub class: FindingClass,
    pub evidence_source: EvidenceSource,
    pub guest_cannot_validate: bool,
    pub uncertainty: UncertaintyNote,
    pub recommended_action: String,
}

/// Fail-closed error surface for the `#339` Sanitized Digital Twin engine.
///
/// Error variants intentionally omit raw secret payloads or private paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DigitalTwinError {
    InvalidSnapshotId,
    EmptyBuildId,
    InvalidBundleId,
    SnapshotNotFound(String),
    DuplicateSnapshotId(String),
    PredictionNotFound(String),
    BundleNotFound(String),
    DuplicateBundleId(String),
    EntryLimitExceeded {
        section: &'static str,
        limit: usize,
    },
    InvalidProposedChange(String),
    PredictionInvalidated {
        prediction_id: String,
        changed_component: String,
    },
}

impl DigitalTwinError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidSnapshotId => "digital_twin_invalid_snapshot_id",
            Self::EmptyBuildId => "digital_twin_empty_build_id",
            Self::InvalidBundleId => "digital_twin_invalid_bundle_id",
            Self::SnapshotNotFound(_) => "digital_twin_snapshot_not_found",
            Self::DuplicateSnapshotId(_) => "digital_twin_duplicate_snapshot_id",
            Self::PredictionNotFound(_) => "digital_twin_prediction_not_found",
            Self::BundleNotFound(_) => "digital_twin_bundle_not_found",
            Self::DuplicateBundleId(_) => "digital_twin_duplicate_bundle_id",
            Self::EntryLimitExceeded { .. } => "digital_twin_entry_limit_exceeded",
            Self::InvalidProposedChange(_) => "digital_twin_invalid_proposed_change",
            Self::PredictionInvalidated { .. } => "digital_twin_prediction_invalidated",
        }
    }
}

impl fmt::Display for DigitalTwinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshotId => write!(f, "snapshot identifier is empty or malformed"),
            Self::EmptyBuildId => write!(f, "snapshot build_id must not be empty"),
            Self::InvalidBundleId => write!(f, "bundle identifier is empty or malformed"),
            Self::SnapshotNotFound(id) => write!(f, "digital twin snapshot `{id}` not found"),
            Self::DuplicateSnapshotId(id) => {
                write!(f, "digital twin snapshot `{id}` already exists")
            }
            Self::PredictionNotFound(id) => write!(f, "digital twin prediction `{id}` not found"),
            Self::BundleNotFound(id) => write!(f, "digital twin bundle `{id}` not found"),
            Self::DuplicateBundleId(id) => write!(f, "digital twin bundle `{id}` already exists"),
            Self::EntryLimitExceeded { section, limit } => {
                write!(f, "snapshot section `{section}` exceeds limit {limit}")
            }
            Self::InvalidProposedChange(msg) => write!(f, "invalid proposed change: {msg}"),
            Self::PredictionInvalidated {
                prediction_id,
                changed_component,
            } => write!(
                f,
                "prediction `{prediction_id}` was invalidated because `{changed_component}` changed; rerun required"
            ),
        }
    }
}

/// Validates a safe ASCII identifier (`a-z`, `A-Z`, `0-9`, `-`, `_`, `.`, `:`), length `1..=64`.
pub(crate) fn is_valid_identifier(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 64
        && !trimmed.contains("..")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Computes a deterministic lowercase 64-char hex SHA-256 digest using `rustic_crypto`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = rustic_crypto::sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Escapes newlines and control characters so canonical line-oriented exports remain unambiguous.
pub(crate) fn sanitize_canonical_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
