// SPDX-License-Identifier: Apache-2.0
//! Signed [`RuntimeManifest`] descriptors, Ed25519 + SHA-256 provenance verification,
//! servicing lifecycle, end-of-support policy, and strict native-vs-guest compatibility
//! evidence separation for `#341`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use rustic_crypto::curve25519::{ed25519_public_from_seed, ed25519_sign, ed25519_verify};
use sha2::{Digest, Sha256};

use crate::runtimes::{
    MAX_RUNTIME_DEPS, RuntimeError, RuntimeVersion, VERSIONED_RUNTIMES_SCHEMA, VersionRange,
    ct_eq_32, validate_identifier,
};

/// Canonical domain separation tag prepended to every signed runtime manifest buffer.
const MANIFEST_SIGNING_DOMAIN: &[u8] = b"RUSTIC-RUNTIME-MANIFEST-V1\0";

/// Supported RusticOS target CPU architectures for versioned runtimes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Arch {
    X86_64 = 1,
    Aarch64 = 2,
    Riscv64 = 3,
}

impl Arch {
    /// Wire/canonical tag byte for deterministic signing.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Canonical lowercase architecture string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
        }
    }

    /// Parses a canonical architecture identifier.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            "riscv64" => Some(Self::Riscv64),
            _ => None,
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Native ABI specification implemented by a versioned runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AbiSpec {
    RusticNativeAbiV1 = 1,
    RusticNativeAbiV2 = 2,
}

impl AbiSpec {
    /// Wire/canonical tag byte for deterministic signing.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Numeric ABI major generation.
    pub const fn abi_major(self) -> u32 {
        match self {
            Self::RusticNativeAbiV1 => 1,
            Self::RusticNativeAbiV2 => 2,
        }
    }

    /// Canonical lowercase ABI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RusticNativeAbiV1 => "rustic-native-abi-v1",
            Self::RusticNativeAbiV2 => "rustic-native-abi-v2",
        }
    }
}

impl fmt::Display for AbiSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Servicing lifecycle state of a versioned runtime release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ServicingStatus {
    /// Fully supported with security and bug-fix updates.
    Active = 1,
    /// Receives security patches only; eligible for policy-bounded pinning.
    SecurityMaintenance = 2,
    /// Past end-of-support: launch only under hardened restrictions with offline export offered.
    EndOfSupportObsolete = 3,
    /// Cryptographically or security revoked: launch unconditionally refused, offline export only.
    Revoked = 4,
}

impl ServicingStatus {
    /// Wire/canonical tag byte for deterministic signing.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Canonical lowercase servicing status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::SecurityMaintenance => "security_maintenance",
            Self::EndOfSupportObsolete => "end_of_support_obsolete",
            Self::Revoked => "revoked",
        }
    }

    /// Returns `true` if this runtime may be launched (possibly with obsolete restrictions).
    pub const fn is_launchable(self) -> bool {
        !matches!(self, Self::Revoked)
    }

    /// Returns `true` when standard [`crate::runtimes::PinPolicy`] allows pinning this release.
    pub const fn allows_standard_pin(self) -> bool {
        matches!(self, Self::Active | Self::SecurityMaintenance)
    }

    /// Returns `true` for `EndOfSupportObsolete`.
    pub const fn is_obsolete(self) -> bool {
        matches!(self, Self::EndOfSupportObsolete)
    }

    /// Returns `true` for `Revoked`.
    pub const fn is_revoked(self) -> bool {
        matches!(self, Self::Revoked)
    }
}

impl fmt::Display for ServicingStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit compatibility evidence class recorded on every [`RuntimeManifest`].
///
/// Native ABI verification (`NativeAbiVerified`) and guest domain adapter compatibility
/// (`GuestDomainAdapter`) are tracked separately, and `LauncherRecognitionOnly` NEVER establishes
/// compatibility (`launcher_recognition_establishes_compat() == false`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum CompatibilityEvidenceKind {
    /// Verified against native RusticOS ABI conformance tests for the declared support window.
    NativeAbiVerified = 1,
    /// Verified only through an isolated guest domain / VM compatibility adapter.
    GuestDomainAdapter = 2,
    /// Recognized by launcher metadata/MIME association only — NOT compatibility proof.
    LauncherRecognitionOnly = 3,
}

impl CompatibilityEvidenceKind {
    /// Wire/canonical tag byte for deterministic signing.
    pub const fn tag(self) -> u8 {
        self as u8
    }

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeAbiVerified => "native_abi_verified",
            Self::GuestDomainAdapter => "guest_domain_adapter",
            Self::LauncherRecognitionOnly => "launcher_recognition_only",
        }
    }

    /// Hard architectural invariant: launcher recognition NEVER establishes compatibility.
    pub const fn launcher_recognition_establishes_compat() -> bool {
        false
    }

    /// Returns `true` ONLY for [`Self::NativeAbiVerified`].
    pub const fn establishes_native_compat(self) -> bool {
        matches!(self, Self::NativeAbiVerified)
    }

    /// Returns `true` ONLY for [`Self::GuestDomainAdapter`].
    pub const fn establishes_guest_compat(self) -> bool {
        matches!(self, Self::GuestDomainAdapter)
    }

    /// Returns `true` for [`Self::LauncherRecognitionOnly`].
    pub const fn is_launcher_recognition_only(self) -> bool {
        matches!(self, Self::LauncherRecognitionOnly)
    }
}

impl fmt::Display for CompatibilityEvidenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hard architectural invariant: launcher recognition NEVER establishes runtime compatibility.
pub const fn launcher_recognition_establishes_compat() -> bool {
    CompatibilityEvidenceKind::launcher_recognition_establishes_compat()
}

/// Audit summary proving native vs guest compatibility evidence separation across a catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSeparationReport {
    pub native_abi_verified: Vec<(String, RuntimeVersion)>,
    pub guest_domain_adapters: Vec<(String, RuntimeVersion)>,
    pub launcher_recognition_only: Vec<(String, RuntimeVersion)>,
    pub native_and_guest_strictly_separated: bool,
    pub launcher_recognition_establishes_compat: bool,
}

/// Classifies a slice of manifests into strictly separate native, guest, and rejected launcher
/// buckets.
pub fn classify_catalog_evidence(manifests: &[RuntimeManifest]) -> EvidenceSeparationReport {
    let mut native_abi_verified = Vec::new();
    let mut guest_domain_adapters = Vec::new();
    let mut launcher_recognition_only = Vec::new();

    for m in manifests {
        let key = (m.runtime_id.clone(), m.version);
        match m.compatibility_evidence {
            CompatibilityEvidenceKind::NativeAbiVerified => native_abi_verified.push(key),
            CompatibilityEvidenceKind::GuestDomainAdapter => guest_domain_adapters.push(key),
            CompatibilityEvidenceKind::LauncherRecognitionOnly => {
                launcher_recognition_only.push(key)
            }
        }
    }

    native_abi_verified.sort();
    guest_domain_adapters.sort();
    launcher_recognition_only.sort();

    EvidenceSeparationReport {
        native_abi_verified,
        guest_domain_adapters,
        launcher_recognition_only,
        native_and_guest_strictly_separated: true,
        launcher_recognition_establishes_compat: launcher_recognition_establishes_compat(),
    }
}

/// Directed versioned dependency on another shared runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeDep {
    pub runtime_id: String,
    pub version_range: VersionRange,
}

impl RuntimeDep {
    /// Creates a new dependency constraint with an inclusive version range.
    pub fn new(runtime_id: &str, version_range: VersionRange) -> Self {
        Self {
            runtime_id: runtime_id.to_string(),
            version_range,
        }
    }
}

/// End-of-support restriction and offline export policy embedded in a [`RuntimeManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndOfSupportPolicy {
    pub restrict_network: bool,
    pub restrict_device_passthrough: bool,
    pub readonly_runtime_mount: bool,
    pub require_offline_export: bool,
    pub recommended_migration_target: Option<String>,
    pub sunset_notice: String,
}

impl EndOfSupportPolicy {
    /// Default policy for an `Active` or `SecurityMaintenance` runtime (already defines hardened
    /// EOS posture if the runtime later transitions to `EndOfSupportObsolete`).
    pub fn active_default(migration_target: Option<&str>) -> Self {
        Self {
            restrict_network: true,
            restrict_device_passthrough: true,
            readonly_runtime_mount: true,
            require_offline_export: true,
            recommended_migration_target: migration_target.map(ToString::to_string),
            sunset_notice: String::from(
                "Supported release; upon end-of-support network and device passthrough will be \
                 restricted and offline export offered.",
            ),
        }
    }

    /// Hardened policy required for `EndOfSupportObsolete` or `Revoked` runtimes.
    pub fn hardened_obsolete(migration_target: Option<&str>, notice: &str) -> Self {
        Self {
            restrict_network: true,
            restrict_device_passthrough: true,
            readonly_runtime_mount: true,
            require_offline_export: true,
            recommended_migration_target: migration_target.map(ToString::to_string),
            sunset_notice: notice.to_string(),
        }
    }

    /// Validates mandatory invariants for the given [`ServicingStatus`].
    pub fn validate(&self, status: ServicingStatus) -> Result<(), RuntimeError> {
        if !self.readonly_runtime_mount {
            return Err(RuntimeError::InvalidEosPolicy);
        }
        match status {
            ServicingStatus::EndOfSupportObsolete => {
                if !self.restrict_network
                    || !self.restrict_device_passthrough
                    || !self.require_offline_export
                {
                    return Err(RuntimeError::InvalidEosPolicy);
                }
            }
            ServicingStatus::Revoked => {
                if !self.require_offline_export {
                    return Err(RuntimeError::InvalidEosPolicy);
                }
            }
            ServicingStatus::Active | ServicingStatus::SecurityMaintenance => {}
        }
        Ok(())
    }
}

/// Cryptographic provenance record attached to a [`RuntimeManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeProvenance {
    pub publisher_id: String,
    pub signer_pubkey: [u8; 32],
    pub content_sha256: [u8; 32],
    pub manifest_sha256: [u8; 32],
    pub signature: [u8; 64],
}

impl RuntimeProvenance {
    /// Creates an unsigned placeholder provenance record for `publisher_id` prior to calling
    /// [`RuntimeManifest::sign_manifest`].
    pub fn unsigned(publisher_id: &str) -> Self {
        Self {
            publisher_id: publisher_id.to_string(),
            signer_pubkey: [0u8; 32],
            content_sha256: [0u8; 32],
            manifest_sha256: [0u8; 32],
            signature: [0u8; 64],
        }
    }
}

/// Signed versioned runtime manifest (`rustic-versioned-runtimes-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeManifest {
    pub schema_version: String,
    pub runtime_id: String,
    pub version: RuntimeVersion,
    pub arch: Arch,
    pub abi: AbiSpec,
    pub dependencies: Vec<RuntimeDep>,
    pub supported_app_versions: VersionRange,
    pub install_size_bytes: u64,
    pub download_size_bytes: u64,
    pub provenance: RuntimeProvenance,
    pub servicing_status: ServicingStatus,
    pub eos_policy: EndOfSupportPolicy,
    pub compatibility_evidence: CompatibilityEvidenceKind,
    pub security_level: u32,
}

impl RuntimeManifest {
    /// Encodes every security-relevant manifest field into deterministic length-prefixed bytes
    /// for SHA-256 hashing and Ed25519 signing/verification.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
        push_str(&mut buf, &self.schema_version);
        push_str(&mut buf, &self.runtime_id);
        push_version(&mut buf, self.version);
        buf.push(self.arch.tag());
        buf.push(self.abi.tag());

        buf.extend_from_slice(&(self.dependencies.len() as u32).to_le_bytes());
        for dep in &self.dependencies {
            push_str(&mut buf, &dep.runtime_id);
            push_version(&mut buf, dep.version_range.min);
            push_version(&mut buf, dep.version_range.max);
        }

        push_version(&mut buf, self.supported_app_versions.min);
        push_version(&mut buf, self.supported_app_versions.max);
        buf.extend_from_slice(&self.install_size_bytes.to_le_bytes());
        buf.extend_from_slice(&self.download_size_bytes.to_le_bytes());

        push_str(&mut buf, &self.provenance.publisher_id);
        buf.extend_from_slice(&self.provenance.signer_pubkey);
        buf.extend_from_slice(&self.provenance.content_sha256);

        buf.push(self.servicing_status.tag());
        buf.push(u8::from(self.eos_policy.restrict_network));
        buf.push(u8::from(self.eos_policy.restrict_device_passthrough));
        buf.push(u8::from(self.eos_policy.readonly_runtime_mount));
        buf.push(u8::from(self.eos_policy.require_offline_export));
        match &self.eos_policy.recommended_migration_target {
            Some(target) => {
                buf.push(1);
                push_str(&mut buf, target);
            }
            None => buf.push(0),
        }
        push_str(&mut buf, &self.eos_policy.sunset_notice);

        buf.push(self.compatibility_evidence.tag());
        buf.extend_from_slice(&self.security_level.to_le_bytes());
        buf
    }

    /// Validates structural fields, hashes `payload_bytes`, and signs the canonical manifest with
    /// Ed25519 `seed` via `rustic_crypto`.
    pub fn sign_manifest(
        &mut self,
        seed: &[u8; 32],
        payload_bytes: &[u8],
    ) -> Result<(), RuntimeError> {
        self.validate_structure()?;
        self.provenance.signer_pubkey = ed25519_public_from_seed(seed);
        self.provenance.content_sha256 = Sha256::digest(payload_bytes).into();
        let canonical = self.canonical_signing_bytes();
        self.provenance.manifest_sha256 = Sha256::digest(&canonical).into();
        self.provenance.signature = ed25519_sign(seed, &canonical);
        Ok(())
    }

    /// Strictly verifies schema, structure, trusted signer key, canonical SHA-256 digest,
    /// Ed25519 signature (`rustic_crypto::curve25519::ed25519_verify`), and optional payload
    /// content SHA-256 digest.
    pub fn verify_provenance(
        &self,
        trusted_pubkeys: &[[u8; 32]],
        payload_bytes: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        self.validate_structure()?;
        if !is_trusted_pubkey(&self.provenance.signer_pubkey, trusted_pubkeys) {
            return Err(RuntimeError::UntrustedSigner);
        }
        let canonical = self.canonical_signing_bytes();
        let actual_manifest_sha: [u8; 32] = Sha256::digest(&canonical).into();
        if !ct_eq_32(&actual_manifest_sha, &self.provenance.manifest_sha256) {
            return Err(RuntimeError::ManifestDigestMismatch);
        }
        ed25519_verify(
            &self.provenance.signer_pubkey,
            &canonical,
            &self.provenance.signature,
        )
        .map_err(|_| RuntimeError::InvalidSignature)?;

        if let Some(payload) = payload_bytes {
            let actual_content_sha: [u8; 32] = Sha256::digest(payload).into();
            if !ct_eq_32(&actual_content_sha, &self.provenance.content_sha256) {
                return Err(RuntimeError::ContentDigestMismatch);
            }
        }
        Ok(())
    }

    /// Verifies that this manifest's [`CompatibilityEvidenceKind`] satisfies `required` without
    /// conflating native ABI verification, guest domain adapters, or launcher recognition.
    pub fn verify_compatibility_evidence(
        &self,
        required: CompatibilityEvidenceKind,
    ) -> Result<(), RuntimeError> {
        if self.compatibility_evidence.is_launcher_recognition_only()
            || required.is_launcher_recognition_only()
        {
            return Err(RuntimeError::LauncherRecognitionNotCompatibility);
        }
        match (required, self.compatibility_evidence) {
            (
                CompatibilityEvidenceKind::NativeAbiVerified,
                CompatibilityEvidenceKind::NativeAbiVerified,
            )
            | (
                CompatibilityEvidenceKind::GuestDomainAdapter,
                CompatibilityEvidenceKind::GuestDomainAdapter,
            ) => Ok(()),
            (
                CompatibilityEvidenceKind::NativeAbiVerified,
                CompatibilityEvidenceKind::GuestDomainAdapter,
            ) => Err(RuntimeError::GuestEvidenceNotNative),
            _ => Err(RuntimeError::EvidenceClassMismatch),
        }
    }

    /// Hard architectural invariant: launcher recognition NEVER establishes compatibility.
    pub const fn launcher_recognition_establishes_compat(&self) -> bool {
        launcher_recognition_establishes_compat()
    }

    /// Formats this manifest's tested application support window for diagnostics and reports.
    pub fn tested_support_window_label(&self) -> String {
        format!(
            "{}@{}: apps {} [{} / {}]",
            self.runtime_id,
            self.version,
            self.supported_app_versions,
            self.compatibility_evidence.as_str(),
            self.servicing_status.as_str()
        )
    }

    /// Validates non-cryptographic structural invariants fail-closed.
    pub fn validate_structure(&self) -> Result<(), RuntimeError> {
        if self.schema_version != VERSIONED_RUNTIMES_SCHEMA {
            return Err(RuntimeError::UnsupportedSchemaVersion);
        }
        validate_identifier(&self.runtime_id, "runtime_id")?;
        validate_identifier(&self.provenance.publisher_id, "publisher_id")?;
        if !self.supported_app_versions.is_valid() {
            return Err(RuntimeError::InvalidVersionRange);
        }
        if self.dependencies.len() > MAX_RUNTIME_DEPS {
            return Err(RuntimeError::TooManyDependencies);
        }
        for dep in &self.dependencies {
            validate_identifier(&dep.runtime_id, "dependency.runtime_id")?;
            if !dep.version_range.is_valid() {
                return Err(RuntimeError::InvalidVersionRange);
            }
            if dep.runtime_id == self.runtime_id {
                return Err(RuntimeError::InvalidIdentifier(
                    "self-referential dependency",
                ));
            }
        }
        self.eos_policy.validate(self.servicing_status)?;
        Ok(())
    }
}

fn push_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_version(buf: &mut Vec<u8>, v: RuntimeVersion) {
    buf.extend_from_slice(&v.major.to_le_bytes());
    buf.extend_from_slice(&v.minor.to_le_bytes());
    buf.extend_from_slice(&v.patch.to_le_bytes());
}

fn is_trusted_pubkey(pk: &[u8; 32], trusted: &[[u8; 32]]) -> bool {
    let mut matched = false;
    for candidate in trusted {
        if ct_eq_32(pk, candidate) {
            matched = true;
        }
    }
    matched
}
