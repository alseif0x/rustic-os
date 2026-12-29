// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Offline Intelligence Packs (`#319`).
//!
//! Architectural invariants:
//! - Explicit versioned, signed pack manifests covering all 8 capability families
//!   (`Language`, `Voice`, `VisionOcr`, `Code`, `DocumentProcessing`, `Conversation`,
//!   `Automation`, `Assistive`) with Ed25519 signature verification and SHA-256 weight
//!   digest checks via `rustic-crypto`.
//! - Separate quality measurement buckets (`HostAssisted`, `LocalCpu`, `Accelerator`) so
//!   performance is reported from measured evidence, never promised from hardware specs alone.
//! - Shared-dependency storage and RAM accounting counting shared dependencies once across
//!   installed packs and reporting exact sizes before download/activation (`preflight_install`).
//! - Offline installation from removable media (`network_enabled = false`), atomic staged
//!   transfers/upgrades with rollback keeping prior active versions intact, selective removal
//!   retaining shared dependencies for sibling capabilities, measured RAM release, and
//!   explicit cache cleanup.
//! - Zero silent cloud fallback: missing packs offline return
//!   [`PackError::OfflinePackUnavailableNoCloudFallback`] with `external_requests == 0`,
//!   while core accessibility and deterministic OS actions keep working with zero packs.

pub mod installer;
pub mod manifest;
pub mod runner;

use alloc::string::String;
use core::fmt;

pub use installer::{
    CacheCleanupReport, InstalledPackRecord, OfflinePackStore, RemovalReport, RollbackReport,
    StagedTransferProgress, StagingId, StoreConfig,
};
pub use manifest::{
    AcceleratorRequirements, ExecutionProfile, PackCapability, PackDependency, PackInstallSource,
    PackManifest, PackProvenance, PreflightReport, QualityMeasurement, StorageAccounting,
};
pub use runner::{
    DeterministicActionKind, DeterministicActionOutput, LocalPackRunner, PackTaskOutput,
    SelfTestReport,
};

/// Stable versioned schema identifier for `#319` Offline Intelligence Packs.
pub const OFFLINE_PACKS_SCHEMA_V1: &str = "rustic-offline-packs-v1";

/// Semantic pack version (`major.minor.patch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl PackVersion {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for PackVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Local intelligence runtime ABI version (`major.minor.patch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuntimeVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

impl RuntimeVersion {
    pub const fn new(major: u16, minor: u16, patch: u16) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Returns `true` iff `self` (installed runtime) satisfies `required`:
    /// exact major match and `(minor, patch) >= (required.minor, required.patch)`.
    pub const fn satisfies(self, required: Self) -> bool {
        self.major == required.major
            && (self.minor > required.minor
                || (self.minor == required.minor && self.patch >= required.patch))
    }
}

impl fmt::Display for RuntimeVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Explicit, fail-closed error surface for Offline Intelligence Packs (`#319`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackError {
    /// Requested pack or network acquisition is unavailable offline; zero remote calls made.
    OfflinePackUnavailableNoCloudFallback {
        pack_id: String,
        external_requests: u64,
        reason: String,
    },
    /// Manifest violates structural, provenance, or measured-quality requirements.
    InvalidManifest(String),
    /// Manifest signer public key is not in the store's trusted publisher set.
    UntrustedSigner,
    /// Ed25519 signature over the canonical manifest payload failed verification.
    InvalidSignature,
    /// Weight payload SHA-256 does not match `provenance.weights_sha256`.
    WeightsDigestMismatch { pack_id: String },
    /// Shared dependency payload SHA-256 does not match the manifest's declared digest.
    DependencyDigestMismatch { dep_id: String },
    /// Required shared dependency payload is absent both from store and install bundle.
    MissingDependencyPayload { dep_id: String },
    /// Host runtime ABI does not satisfy the pack's `required_runtime_version`.
    IncompatibleRuntime {
        required: RuntimeVersion,
        actual: RuntimeVersion,
    },
    /// Available RAM is below the pack's required minimum or observed footprint.
    InsufficientRam {
        required_bytes: u64,
        available_bytes: u64,
    },
    /// Caller has not accepted the pack's redistribution license.
    LicenseNotAccepted { pack_id: String, license: String },
    /// Pack does not support local CPU execution.
    CpuUnsupported { pack_id: String },
    /// Staged transfer did not receive all expected bytes before commit.
    InterruptedTransfer {
        expected_bytes: u64,
        received_bytes: u64,
    },
    /// Staged transfer attempted to exceed the declared payload length.
    TransferOverflow {
        expected_bytes: u64,
        received_bytes: u64,
    },
    /// Unknown or already finalized staging handle.
    StagingNotFound(StagingId),
    /// Target pack is not currently installed.
    PackNotInstalled(String),
    /// Local CPU self-test failed verification.
    SelfTestFailed { pack_id: String, reason: String },
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OfflinePackUnavailableNoCloudFallback {
                pack_id,
                external_requests,
                reason,
            } => write!(
                f,
                "offline pack `{pack_id}` unavailable ({reason}); silent cloud fallback disabled (external_requests={external_requests})"
            ),
            Self::InvalidManifest(msg) => write!(f, "invalid pack manifest: {msg}"),
            Self::UntrustedSigner => write!(f, "pack manifest signer key is not trusted"),
            Self::InvalidSignature => write!(f, "pack manifest Ed25519 signature invalid"),
            Self::WeightsDigestMismatch { pack_id } => {
                write!(f, "SHA-256 weight digest mismatch for pack `{pack_id}`")
            }
            Self::DependencyDigestMismatch { dep_id } => {
                write!(
                    f,
                    "SHA-256 digest mismatch for shared dependency `{dep_id}`"
                )
            }
            Self::MissingDependencyPayload { dep_id } => {
                write!(
                    f,
                    "missing payload for required shared dependency `{dep_id}`"
                )
            }
            Self::IncompatibleRuntime { required, actual } => write!(
                f,
                "incompatible runtime: pack requires {required}, host provides {actual}"
            ),
            Self::InsufficientRam {
                required_bytes,
                available_bytes,
            } => write!(
                f,
                "insufficient RAM: requires {required_bytes} bytes, available {available_bytes} bytes"
            ),
            Self::LicenseNotAccepted { pack_id, license } => write!(
                f,
                "redistribution license `{license}` must be accepted before installing `{pack_id}`"
            ),
            Self::CpuUnsupported { pack_id } => {
                write!(f, "pack `{pack_id}` does not support local CPU execution")
            }
            Self::InterruptedTransfer {
                expected_bytes,
                received_bytes,
            } => write!(
                f,
                "interrupted pack transfer: received {received_bytes} of {expected_bytes} bytes"
            ),
            Self::TransferOverflow {
                expected_bytes,
                received_bytes,
            } => write!(
                f,
                "pack transfer overflow: received {received_bytes} bytes, declared {expected_bytes} bytes"
            ),
            Self::StagingNotFound(id) => write!(f, "staging session {} not found", id.0),
            Self::PackNotInstalled(id) => write!(f, "pack `{id}` is not installed"),
            Self::SelfTestFailed { pack_id, reason } => {
                write!(f, "self-test failed for pack `{pack_id}`: {reason}")
            }
        }
    }
}
