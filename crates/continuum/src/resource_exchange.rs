// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` RO-VMO Resource Exchange (`#343`).
//!
//! Architectural invariants (`ADR-0002`, Clean Edition safe — 0% AI/LLM dependencies):
//! - Explicitly compares three resource sharing modes: [`SharingMode::ReadOnlyMapping`],
//!   [`SharingMode::SharedService`], and [`SharingMode::IsolatedInstance`].
//! - Enforces [`EligibilityPolicy`] over resource version pinning, backend compatibility,
//!   space/trust domain, licensing, and privacy policy — defaulting fail-closed to
//!   [`SharingMode::IsolatedInstance`] whenever guarantees are unavailable.
//! - Keeps immutable read-only data sharing evidence ([`IsolationEvidenceKind::ImmutableReadOnlyDataMapping`])
//!   strictly distinct from executable shared-service isolation evidence
//!   ([`IsolationEvidenceKind::ExecutableSharedServiceSandbox`]).
//! - Strictly confines prompts, token/KV caches, private buffers, credentials, generated
//!   outputs, and private diagnostics inside per-client [`ClientSessionIsolation`] arenas —
//!   never in shared RO-VMO pages or cross-client caches/diagnostics.
//! - Provides revocable RO-VMO leases, bounded request queues, fair resource accounting
//!   ([`ResourceManagerView`]), idle lease eviction, active-pinned version retirement,
//!   fault recovery (client termination, single lease revocation, broker crash/restart),
//!   and an honest 5-client vs 5-isolated benchmark reporting both overhead and savings.

pub mod benchmark;
pub mod broker;
pub mod lease;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use benchmark::{
    BenchmarkWorkloadMetrics, FiveClientBenchmarkReport, benchmark_five_clients_vs_isolated,
};
pub use broker::{
    BrokerConfig, CleanupAuditReport, ClientTerminationReport, EvictionReport, FaultRecoveryReport,
    LeaseRequest, ResourceExchangeBroker, ResourceManagerView, ResourceRegistration,
    VersionRetirementReport, WorkloadEvaluationReport,
};
pub use lease::{
    ClientId, ClientSessionIsolation, LeakAuditReport, LeaseId, LeaseState, ResourceVersion,
    RoVmoId, RoVmoLease, RoVmoLifecycle, RoVmoObject,
};
pub use rustic_agent::SpaceId;

/// Stable versioned schema identifier for `#343` RO-VMO Resource Exchange reports.
pub const RESOURCE_EXCHANGE_SCHEMA_V1: &str = "continuum-resource-exchange-v1";

/// Resource sharing mode evaluated by [`EligibilityPolicy`] and [`ResourceExchangeBroker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SharingMode {
    /// Immutable read-only backing object mapped across eligible clients with zero shared mutable state.
    ReadOnlyMapping,
    /// Shared executable service behind an explicitly verified sandbox boundary.
    SharedService,
    /// Unshared per-client isolated instance (fail-closed default whenever guarantees are unavailable).
    IsolatedInstance,
}

impl SharingMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyMapping => "read_only_mapping",
            Self::SharedService => "shared_service",
            Self::IsolatedInstance => "isolated_instance",
        }
    }
}

impl fmt::Display for SharingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicitly separated isolation evidence class.
///
/// Immutable read-only data sharing evidence is NEVER conflated with executable
/// shared-service isolation evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IsolationEvidenceKind {
    /// Backing object is cryptographically sealed read-only data (non-executable pages).
    ImmutableReadOnlyDataMapping,
    /// Executable shared service carries independent sandbox & tenant isolation verification.
    ExecutableSharedServiceSandbox,
    /// Fail-closed fallback: each client runs an isolated private copy.
    FullProcessIsolationFallback,
}

impl IsolationEvidenceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImmutableReadOnlyDataMapping => "immutable_read_only_data_mapping",
            Self::ExecutableSharedServiceSandbox => "executable_shared_service_sandbox",
            Self::FullProcessIsolationFallback => "full_process_isolation_fallback",
        }
    }
}

/// Distinct resource classes evaluated separately in [`ResourceManagerView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceKind {
    Font,
    Dictionary,
    ModelWeights,
    TranslationModel,
    SpeechModel,
    RenderingAsset,
    MultimediaDecoder,
    PublicCache,
}

impl ResourceKind {
    /// All 8 resource kinds evaluated independently.
    pub const ALL: [Self; 8] = [
        Self::Font,
        Self::Dictionary,
        Self::ModelWeights,
        Self::TranslationModel,
        Self::SpeechModel,
        Self::RenderingAsset,
        Self::MultimediaDecoder,
        Self::PublicCache,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Font => "font",
            Self::Dictionary => "dictionary",
            Self::ModelWeights => "model_weights",
            Self::TranslationModel => "translation_model",
            Self::SpeechModel => "speech_model",
            Self::RenderingAsset => "rendering_asset",
            Self::MultimediaDecoder => "multimedia_decoder",
            Self::PublicCache => "public_cache",
        }
    }

    /// Returns `true` for resource classes that contain executable codec/runtime state
    /// rather than purely inert immutable data blobs.
    pub const fn involves_executable_component(self) -> bool {
        matches!(self, Self::MultimediaDecoder)
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Trust domain governing cross-client sharing boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrustDomain {
    /// Signed immutable system-level resource shareable within an authorized space.
    SystemImmutable,
    /// Resource scoped strictly to a single RusticOS `SpaceId`.
    WorkspaceSpace(SpaceId),
    /// Untrusted or high-sensitivity domain requiring isolated instances.
    IsolatedUntrusted(u32),
}

/// Licensing class checked before allowing cross-client resource sharing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LicenseClass {
    /// Freely redistributable / locally shareable open asset or weights.
    OpenRedistributable,
    /// Locally shareable across same-user / same-space processes under license terms.
    LocalSharedPermitted,
    /// Restricted to a single isolated process instance; sharing prohibited.
    SingleProcessRestricted,
}

/// Privacy classification checked before allowing cross-client sharing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivacyPolicy {
    /// Public immutable asset containing zero user-derived or confidential data.
    PublicImmutable,
    /// Immutable resource scoped to a single workspace `SpaceId`.
    SpaceScopedImmutable,
    /// Contains confidential or user-private state; cross-client sharing strictly forbidden.
    ConfidentialPrivate,
}

/// Input attributes evaluated by [`EligibilityPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEligibilityInput {
    pub resource_key: String,
    pub version: ResourceVersion,
    pub kind: ResourceKind,
    pub backend: String,
    pub trust_domain: TrustDomain,
    pub owner_space: SpaceId,
    pub license: LicenseClass,
    pub privacy_policy: PrivacyPolicy,
    pub immutable_verified: bool,
    pub shared_service_sandbox_verified: bool,
}

/// Outcome of evaluating [`EligibilityPolicy::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EligibilityDecision {
    pub granted_mode: SharingMode,
    pub isolation_evidence: IsolationEvidenceKind,
    pub fell_back_to_isolated: bool,
    pub reason: String,
}

/// Explicit policy gating whether a resource may be shared as RO-VMO, as a
/// shared service, or must fail closed to [`SharingMode::IsolatedInstance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EligibilityPolicy {
    pub require_version_pin: bool,
    pub allowed_backends: Vec<String>,
    pub allowed_licenses: Vec<LicenseClass>,
    pub allow_shared_service: bool,
    pub require_immutable_verification: bool,
    pub require_shared_service_sandbox_evidence: bool,
}

impl EligibilityPolicy {
    /// Conservative default policy allowing verified read-only immutable mapping
    /// across explicitly allowlisted backends and open/local-shared licenses.
    pub fn strict_default() -> Self {
        Self {
            require_version_pin: true,
            allowed_backends: alloc::vec![
                String::from("cpu-ro-vmo"),
                String::from("font-atlas-ro"),
                String::from("dict-mmap-ro"),
                String::from("decoder-sandbox-v1"),
            ],
            allowed_licenses: alloc::vec![
                LicenseClass::OpenRedistributable,
                LicenseClass::LocalSharedPermitted,
            ],
            allow_shared_service: true,
            require_immutable_verification: true,
            require_shared_service_sandbox_evidence: true,
        }
    }

    /// Evaluates cross-space/trust-domain compatibility first (hard error on boundary violation),
    /// then checks version, backend, licensing, privacy, and mode-specific isolation evidence,
    /// defaulting fail-closed to [`SharingMode::IsolatedInstance`] whenever guarantees are absent.
    pub fn evaluate(
        &self,
        input: &ResourceEligibilityInput,
        client_space: SpaceId,
        client_domain: TrustDomain,
        requested_mode: SharingMode,
    ) -> Result<EligibilityDecision, ExchangeError> {
        // Hard trust-domain / space isolation boundary check (`ADR-0002`).
        match (input.trust_domain, client_domain) {
            (TrustDomain::WorkspaceSpace(res_space), TrustDomain::WorkspaceSpace(cli_space)) => {
                if res_space != cli_space || input.owner_space != client_space {
                    return Err(ExchangeError::IncompatibleSpaceOrTrustDomain {
                        resource_key: input.resource_key.clone(),
                        resource_space: input.owner_space,
                        client_space,
                        reason: String::from(
                            "cross-space resource sharing is strictly forbidden across distinct spaces",
                        ),
                    });
                }
            }
            (TrustDomain::WorkspaceSpace(_), _) => {
                return Err(ExchangeError::IncompatibleSpaceOrTrustDomain {
                    resource_key: input.resource_key.clone(),
                    resource_space: input.owner_space,
                    client_space,
                    reason: String::from(
                        "workspace-scoped resource cannot be shared with a different trust domain",
                    ),
                });
            }
            (TrustDomain::IsolatedUntrusted(res_tag), TrustDomain::IsolatedUntrusted(cli_tag)) => {
                if res_tag != cli_tag {
                    return Err(ExchangeError::IncompatibleSpaceOrTrustDomain {
                        resource_key: input.resource_key.clone(),
                        resource_space: input.owner_space,
                        client_space,
                        reason: String::from("distinct untrusted domains cannot share resources"),
                    });
                }
            }
            (TrustDomain::SystemImmutable, TrustDomain::IsolatedUntrusted(_)) => {
                if requested_mode != SharingMode::IsolatedInstance {
                    return Ok(fallback_decision(
                        "untrusted client domain defaults to isolated instance",
                    ));
                }
            }
            (TrustDomain::IsolatedUntrusted(_), _) => {
                return Err(ExchangeError::IncompatibleSpaceOrTrustDomain {
                    resource_key: input.resource_key.clone(),
                    resource_space: input.owner_space,
                    client_space,
                    reason: String::from(
                        "untrusted resource cannot be shared into a trusted workspace domain",
                    ),
                });
            }
            (TrustDomain::SystemImmutable, TrustDomain::SystemImmutable)
            | (TrustDomain::SystemImmutable, TrustDomain::WorkspaceSpace(_)) => {
                if input.privacy_policy == PrivacyPolicy::SpaceScopedImmutable
                    && input.owner_space != client_space
                {
                    return Err(ExchangeError::IncompatibleSpaceOrTrustDomain {
                        resource_key: input.resource_key.clone(),
                        resource_space: input.owner_space,
                        client_space,
                        reason: String::from(
                            "space-scoped immutable resource cannot cross space boundaries",
                        ),
                    });
                }
            }
        }

        if requested_mode == SharingMode::IsolatedInstance {
            return Ok(EligibilityDecision {
                granted_mode: SharingMode::IsolatedInstance,
                isolation_evidence: IsolationEvidenceKind::FullProcessIsolationFallback,
                fell_back_to_isolated: false,
                reason: String::from("caller requested isolated instance"),
            });
        }

        if self.require_version_pin && input.version.0 == 0 {
            return Ok(fallback_decision(
                "unpinned resource version (v0) cannot be shared; falling back to isolated instance",
            ));
        }

        if !self.allowed_backends.iter().any(|b| b == &input.backend) {
            return Ok(fallback_decision(&format!(
                "backend `{}` is not allowlisted for sharing; falling back to isolated instance",
                input.backend
            )));
        }

        if !self.allowed_licenses.contains(&input.license) {
            return Ok(fallback_decision(
                "license policy restricts resource to a single process; falling back to isolated instance",
            ));
        }

        if input.privacy_policy == PrivacyPolicy::ConfidentialPrivate {
            return Ok(fallback_decision(
                "confidential/private resource policy prohibits sharing; falling back to isolated instance",
            ));
        }

        match requested_mode {
            SharingMode::ReadOnlyMapping => {
                if input.kind.involves_executable_component() {
                    return Ok(fallback_decision(
                        "executable component cannot use read-only data mapping evidence alone; falling back to isolated instance",
                    ));
                }
                if self.require_immutable_verification && !input.immutable_verified {
                    return Ok(fallback_decision(
                        "immutable backing verification unavailable; falling back to isolated instance",
                    ));
                }
                Ok(EligibilityDecision {
                    granted_mode: SharingMode::ReadOnlyMapping,
                    isolation_evidence: IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
                    fell_back_to_isolated: false,
                    reason: String::from(
                        "verified immutable read-only RO-VMO mapping eligible within trust domain",
                    ),
                })
            }
            SharingMode::SharedService => {
                if !self.allow_shared_service {
                    return Ok(fallback_decision(
                        "shared executable service disabled by policy; falling back to isolated instance",
                    ));
                }
                // Immutable data verification NEVER substitutes for executable shared-service isolation evidence.
                if self.require_shared_service_sandbox_evidence
                    && !input.shared_service_sandbox_verified
                {
                    return Ok(fallback_decision(
                        "executable shared-service sandbox isolation evidence unavailable (immutable data evidence is insufficient); falling back to isolated instance",
                    ));
                }
                Ok(EligibilityDecision {
                    granted_mode: SharingMode::SharedService,
                    isolation_evidence: IsolationEvidenceKind::ExecutableSharedServiceSandbox,
                    fell_back_to_isolated: false,
                    reason: String::from(
                        "executable shared service verified with independent sandbox isolation evidence",
                    ),
                })
            }
            SharingMode::IsolatedInstance => unreachable!(),
        }
    }
}

fn fallback_decision(reason: &str) -> EligibilityDecision {
    EligibilityDecision {
        granted_mode: SharingMode::IsolatedInstance,
        isolation_evidence: IsolationEvidenceKind::FullProcessIsolationFallback,
        fell_back_to_isolated: true,
        reason: String::from(reason),
    }
}

/// Fail-closed error surface for the `#343` RO-VMO Resource Exchange broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    /// Attempted sharing across incompatible RusticOS spaces or trust domains.
    IncompatibleSpaceOrTrustDomain {
        resource_key: String,
        resource_space: SpaceId,
        client_space: SpaceId,
        reason: String,
    },
    /// Broker request queue reached its hard capacity ceiling.
    BoundedQueueFull { capacity: usize, queued: usize },
    /// Malformed resource registration or configuration.
    InvalidResource(String),
    /// Requested resource key is not registered in the broker.
    ResourceNotFound(String),
    /// Unknown lease identifier.
    LeaseNotFound(LeaseId),
    /// Lease is no longer active (revoked, released, expired, or client terminated).
    LeaseInactive {
        lease_id: LeaseId,
        state: LeaseState,
    },
    /// Client session is not registered or was terminated.
    ClientNotFound(ClientId),
    /// Backing RO-VMO payload failed SHA-256 integrity verification.
    DigestMismatch { resource_key: String },
    /// Attempting to retire to a version <= currently active version.
    VersionNotNewer {
        resource_key: String,
        current: ResourceVersion,
        proposed: ResourceVersion,
    },
    /// Lease references a stale broker epoch before recovery.
    EpochStale {
        lease_id: LeaseId,
        lease_epoch: u64,
        broker_epoch: u64,
    },
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompatibleSpaceOrTrustDomain {
                resource_key,
                resource_space,
                client_space,
                reason,
            } => write!(
                f,
                "incompatible space/trust domain for `{resource_key}` (resource_space={}, client_space={}): {reason}",
                resource_space.0, client_space.0
            ),
            Self::BoundedQueueFull { capacity, queued } => {
                write!(f, "broker request queue full ({queued}/{capacity})")
            }
            Self::InvalidResource(msg) => write!(f, "invalid resource registration: {msg}"),
            Self::ResourceNotFound(key) => write!(f, "resource `{key}` not found"),
            Self::LeaseNotFound(id) => write!(f, "lease {} not found", id.0),
            Self::LeaseInactive { lease_id, state } => {
                write!(f, "lease {} is inactive ({state:?})", lease_id.0)
            }
            Self::ClientNotFound(id) => write!(f, "client {} not found", id.0),
            Self::DigestMismatch { resource_key } => {
                write!(f, "RO-VMO SHA-256 digest mismatch for `{resource_key}`")
            }
            Self::VersionNotNewer {
                resource_key,
                current,
                proposed,
            } => write!(
                f,
                "cannot retire `{resource_key}` from v{} to non-newer v{}",
                current.0, proposed.0
            ),
            Self::EpochStale {
                lease_id,
                lease_epoch,
                broker_epoch,
            } => write!(
                f,
                "lease {} carries stale epoch {lease_epoch} (broker epoch {broker_epoch})",
                lease_id.0
            ),
        }
    }
}
