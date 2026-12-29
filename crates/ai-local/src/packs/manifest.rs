// SPDX-License-Identifier: Apache-2.0
//! Signed Offline Intelligence Pack manifests, capability families, provenance,
//! measured-quality buckets, and shared-dependency storage accounting (`#319`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_crypto::{ed25519_public_from_seed, ed25519_sign, ed25519_verify, sha256};

use super::{PackError, PackVersion, RuntimeVersion};

const MANIFEST_SIGNING_DOMAIN: &[u8] = b"rustic-offline-pack-manifest-v1\0";

/// All 8 Offline Intelligence Pack capability families (`#319`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackCapability {
    Language,
    Voice,
    VisionOcr,
    Code,
    DocumentProcessing,
    Conversation,
    Automation,
    Assistive,
}

impl PackCapability {
    /// Complete ordered list of all 8 capability families.
    pub const ALL: [Self; 8] = [
        Self::Language,
        Self::Voice,
        Self::VisionOcr,
        Self::Code,
        Self::DocumentProcessing,
        Self::Conversation,
        Self::Automation,
        Self::Assistive,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Language => "language",
            Self::Voice => "voice",
            Self::VisionOcr => "vision_ocr",
            Self::Code => "code",
            Self::DocumentProcessing => "document_processing",
            Self::Conversation => "conversation",
            Self::Automation => "automation",
            Self::Assistive => "assistive",
        }
    }

    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::Language => 1,
            Self::Voice => 2,
            Self::VisionOcr => 3,
            Self::Code => 4,
            Self::DocumentProcessing => 5,
            Self::Conversation => 6,
            Self::Automation => 7,
            Self::Assistive => 8,
        }
    }
}

impl fmt::Display for PackCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Distinct execution profile buckets for measured quality/performance reporting.
///
/// Benchmarks are always bucketed separately so hardware specifications alone
/// never promise performance across different execution environments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExecutionProfile {
    HostAssisted,
    LocalCpu,
    Accelerator,
}

impl ExecutionProfile {
    pub const ALL: [Self; 3] = [Self::HostAssisted, Self::LocalCpu, Self::Accelerator];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostAssisted => "host_assisted",
            Self::LocalCpu => "local_cpu",
            Self::Accelerator => "accelerator",
        }
    }

    pub const fn wire_tag(self) -> u8 {
        match self {
            Self::HostAssisted => 1,
            Self::LocalCpu => 2,
            Self::Accelerator => 3,
        }
    }
}

impl fmt::Display for ExecutionProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Measured quality and performance record tied to one explicit [`ExecutionProfile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QualityMeasurement {
    pub profile: ExecutionProfile,
    pub benchmark_suite: String,
    pub measured_latency_ms: u32,
    /// Throughput in tenths of units/tokens per second (pure integer `#![no_std]`).
    pub throughput_x10: u32,
    /// Quality score percentage (`0..=100`).
    pub quality_score_pct: u8,
    pub hardware_note: String,
    /// Must be `true`: measurements must come from benchmark runs, never hardware-spec guesses.
    pub measured_not_estimated: bool,
}

/// Cryptographic and upstream model provenance attached to every pack manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackProvenance {
    pub author: String,
    pub source_uri: String,
    pub weights_sha256: [u8; 32],
    pub build_id: String,
}

/// Explicit hardware accelerator requirement descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceleratorRequirements {
    pub required: bool,
    pub optional_backends: Vec<String>,
    pub min_vram_bytes: u64,
}

impl AcceleratorRequirements {
    /// CPU-capable profile with no mandatory hardware accelerator.
    pub const fn cpu_only() -> Self {
        Self {
            required: false,
            optional_backends: Vec::new(),
            min_vram_bytes: 0,
        }
    }
}

/// Shared runtime or tokenizer dependency shared across sibling capability packs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackDependency {
    pub dep_id: String,
    pub version: PackVersion,
    pub sha256: [u8; 32],
    pub download_bytes: u64,
    pub installed_bytes: u64,
    pub ram_bytes: u64,
    pub license: String,
}

/// Origin used to acquire or stage an Offline Intelligence Pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackInstallSource {
    /// Offline archive read directly from removable media (zero network activity).
    RemovableMedia {
        media_label: String,
        archive_path: String,
    },
    /// Optional network acquisition (strictly rejected when networking is disabled).
    NetworkAcquisition { mirror_uri: String },
}

impl PackInstallSource {
    pub const fn requires_network(&self) -> bool {
        matches!(self, Self::NetworkAcquisition { .. })
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RemovableMedia { .. } => "removable_media",
            Self::NetworkAcquisition { .. } => "network_acquisition",
        }
    }
}

/// Signed, versioned manifest describing an Offline Intelligence Pack (`#319`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackManifest {
    pub pack_id: String,
    pub version: PackVersion,
    pub capability: PackCapability,
    pub provenance: PackProvenance,
    pub required_runtime_version: RuntimeVersion,
    pub supported_languages: Vec<String>,
    pub redistribution_license: String,
    pub download_bytes: u64,
    pub installed_bytes: u64,
    pub min_ram_bytes: u64,
    pub observed_ram_bytes: u64,
    pub cpu_supported: bool,
    pub accelerator_requirements: AcceleratorRequirements,
    pub expected_workload: String,
    pub quality_measurements: Vec<QualityMeasurement>,
    pub shared_dependencies: Vec<PackDependency>,
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl PackManifest {
    /// Produces the deterministic, domain-separated canonical byte payload covered
    /// by the manifest's Ed25519 signature.
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
        push_str(&mut out, &self.pack_id);
        push_version(&mut out, self.version);
        out.push(self.capability.wire_tag());

        push_str(&mut out, &self.provenance.author);
        push_str(&mut out, &self.provenance.source_uri);
        out.extend_from_slice(&self.provenance.weights_sha256);
        push_str(&mut out, &self.provenance.build_id);

        push_runtime_version(&mut out, self.required_runtime_version);

        push_u32(&mut out, self.supported_languages.len() as u32);
        for lang in &self.supported_languages {
            push_str(&mut out, lang);
        }

        push_str(&mut out, &self.redistribution_license);
        push_u64(&mut out, self.download_bytes);
        push_u64(&mut out, self.installed_bytes);
        push_u64(&mut out, self.min_ram_bytes);
        push_u64(&mut out, self.observed_ram_bytes);
        out.push(u8::from(self.cpu_supported));

        out.push(u8::from(self.accelerator_requirements.required));
        push_u32(
            &mut out,
            self.accelerator_requirements.optional_backends.len() as u32,
        );
        for backend in &self.accelerator_requirements.optional_backends {
            push_str(&mut out, backend);
        }
        push_u64(&mut out, self.accelerator_requirements.min_vram_bytes);

        push_str(&mut out, &self.expected_workload);

        push_u32(&mut out, self.quality_measurements.len() as u32);
        for m in &self.quality_measurements {
            out.push(m.profile.wire_tag());
            push_str(&mut out, &m.benchmark_suite);
            push_u32(&mut out, m.measured_latency_ms);
            push_u32(&mut out, m.throughput_x10);
            out.push(m.quality_score_pct);
            push_str(&mut out, &m.hardware_note);
            out.push(u8::from(m.measured_not_estimated));
        }

        push_u32(&mut out, self.shared_dependencies.len() as u32);
        for dep in &self.shared_dependencies {
            push_str(&mut out, &dep.dep_id);
            push_version(&mut out, dep.version);
            out.extend_from_slice(&dep.sha256);
            push_u64(&mut out, dep.download_bytes);
            push_u64(&mut out, dep.installed_bytes);
            push_u64(&mut out, dep.ram_bytes);
            push_str(&mut out, &dep.license);
        }

        out.extend_from_slice(&self.signer_pubkey);
        out
    }

    /// Signs the canonical manifest payload using RFC 8032 Ed25519 via `rustic-crypto`.
    pub fn sign(&mut self, seed: &[u8; 32]) {
        self.signer_pubkey = ed25519_public_from_seed(seed);
        let payload = self.canonical_payload();
        self.signature = ed25519_sign(seed, &payload);
    }

    /// Verifies that `signer_pubkey` is trusted and that `signature` is valid over
    /// the canonical manifest payload.
    pub fn verify_signature(&self, trusted_pubkeys: &[[u8; 32]]) -> Result<(), PackError> {
        if !trusted_pubkeys.iter().any(|k| k == &self.signer_pubkey) {
            return Err(PackError::UntrustedSigner);
        }
        let payload = self.canonical_payload();
        ed25519_verify(&self.signer_pubkey, &payload, &self.signature)
            .map_err(|_| PackError::InvalidSignature)
    }

    /// Verifies the weight payload SHA-256 digest against `provenance.weights_sha256`.
    pub fn verify_weights_digest(&self, weights: &[u8]) -> Result<(), PackError> {
        let actual = sha256(weights);
        if actual == self.provenance.weights_sha256 {
            Ok(())
        } else {
            Err(PackError::WeightsDigestMismatch {
                pack_id: self.pack_id.clone(),
            })
        }
    }

    /// Validates structural metadata, provenance, measured-quality honesty, and dependencies.
    pub fn validate_structure(&self) -> Result<(), PackError> {
        if self.pack_id.trim().is_empty() {
            return Err(PackError::InvalidManifest(String::from(
                "pack_id must not be empty",
            )));
        }
        if self.provenance.author.trim().is_empty()
            || self.provenance.source_uri.trim().is_empty()
            || self.provenance.build_id.trim().is_empty()
        {
            return Err(PackError::InvalidManifest(String::from(
                "provenance author, source_uri, and build_id are required",
            )));
        }
        if self.supported_languages.is_empty()
            || self
                .supported_languages
                .iter()
                .any(|lang| lang.trim().is_empty())
        {
            return Err(PackError::InvalidManifest(String::from(
                "at least one non-empty supported_languages entry is required",
            )));
        }
        if self.redistribution_license.trim().is_empty() {
            return Err(PackError::InvalidManifest(String::from(
                "redistribution_license must not be empty",
            )));
        }
        if self.expected_workload.trim().is_empty() {
            return Err(PackError::InvalidManifest(String::from(
                "expected_workload must not be empty",
            )));
        }
        if self.download_bytes == 0 || self.installed_bytes == 0 {
            return Err(PackError::InvalidManifest(String::from(
                "download_bytes and installed_bytes must be > 0",
            )));
        }
        if self.min_ram_bytes == 0 || self.observed_ram_bytes < self.min_ram_bytes {
            return Err(PackError::InvalidManifest(String::from(
                "min_ram_bytes must be > 0 and observed_ram_bytes >= min_ram_bytes",
            )));
        }
        if self.quality_measurements.is_empty() {
            return Err(PackError::InvalidManifest(String::from(
                "at least one measured quality benchmark bucket is required",
            )));
        }
        for m in &self.quality_measurements {
            if !m.measured_not_estimated {
                return Err(PackError::InvalidManifest(format!(
                    "quality measurement `{}` must be measured, never estimated from hardware specs alone",
                    m.benchmark_suite
                )));
            }
            if m.benchmark_suite.trim().is_empty() || m.hardware_note.trim().is_empty() {
                return Err(PackError::InvalidManifest(String::from(
                    "quality measurement benchmark_suite and hardware_note must not be empty",
                )));
            }
            if m.quality_score_pct > 100 {
                return Err(PackError::InvalidManifest(String::from(
                    "quality_score_pct must be <= 100",
                )));
            }
        }

        let mut seen_deps = BTreeSet::new();
        for dep in &self.shared_dependencies {
            if dep.dep_id.trim().is_empty() || dep.license.trim().is_empty() {
                return Err(PackError::InvalidManifest(String::from(
                    "shared dependency dep_id and license must not be empty",
                )));
            }
            if dep.download_bytes == 0 || dep.installed_bytes == 0 {
                return Err(PackError::InvalidManifest(format!(
                    "shared dependency `{}` sizes must be > 0",
                    dep.dep_id
                )));
            }
            if !seen_deps.insert(dep.dep_id.as_str()) {
                return Err(PackError::InvalidManifest(format!(
                    "duplicate shared dependency `{}` in manifest",
                    dep.dep_id
                )));
            }
        }
        Ok(())
    }

    /// Returns all quality measurements recorded in a specific [`ExecutionProfile`] bucket.
    pub fn measurements_for(&self, profile: ExecutionProfile) -> Vec<&QualityMeasurement> {
        self.quality_measurements
            .iter()
            .filter(|m| m.profile == profile)
            .collect()
    }

    /// Returns `[has_host_assisted, has_local_cpu, has_accelerator]`.
    pub fn profile_buckets_present(&self) -> [bool; 3] {
        [
            !self
                .measurements_for(ExecutionProfile::HostAssisted)
                .is_empty(),
            !self.measurements_for(ExecutionProfile::LocalCpu).is_empty(),
            !self
                .measurements_for(ExecutionProfile::Accelerator)
                .is_empty(),
        ]
    }
}

/// Exact storage and RAM accounting with shared dependencies counted strictly once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageAccounting {
    /// Download bytes required (for preflight: incremental bytes excluding already-installed shared deps).
    pub download_bytes: u64,
    /// Private installed bytes across active packs (excluding shared dependencies).
    pub installed_unique_bytes: u64,
    /// Installed bytes across shared dependencies, each dependency counted once.
    pub shared_dependency_bytes: u64,
    /// Warm pack caches plus reclaimable orphan cache bytes.
    pub cache_bytes: u64,
    /// Exact total on-disk footprint: `installed_unique_bytes + shared_dependency_bytes + cache_bytes`.
    pub total_footprint_bytes: u64,
    /// Minimum required RAM across accounted packs and shared dependencies.
    pub min_ram_bytes: u64,
    /// Observed resident RAM across accounted packs and shared dependencies (counted once).
    pub observed_ram_bytes: u64,
    /// Count of shared dependencies already present and reused without redownloading.
    pub shared_deps_reused_count: usize,
}

/// Pre-download / pre-activation compatibility and footprint report returned by `preflight_install`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightReport {
    pub pack_id: String,
    pub version: PackVersion,
    pub capability: PackCapability,
    pub source_kind: &'static str,
    pub accounting: StorageAccounting,
    pub reused_shared_deps: Vec<String>,
    pub new_shared_deps: Vec<String>,
    pub upgrade_from: Option<PackVersion>,
    pub signature_valid: bool,
    pub runtime_compatible: bool,
    pub ram_sufficient: bool,
    pub cpu_supported: bool,
    pub license_accepted: bool,
    pub network_allowed: bool,
    pub can_activate: bool,
    pub refusal_reason: Option<PackError>,
    pub external_requests: u64,
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_version(out: &mut Vec<u8>, v: PackVersion) {
    out.extend_from_slice(&v.major.to_le_bytes());
    out.extend_from_slice(&v.minor.to_le_bytes());
    out.extend_from_slice(&v.patch.to_le_bytes());
}

fn push_runtime_version(out: &mut Vec<u8>, v: RuntimeVersion) {
    out.extend_from_slice(&v.major.to_le_bytes());
    out.extend_from_slice(&v.minor.to_le_bytes());
    out.extend_from_slice(&v.patch.to_le_bytes());
}
