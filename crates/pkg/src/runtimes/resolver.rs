// SPDX-License-Identifier: Apache-2.0
//! Deterministic versioned runtime resolver (`#341`): newest-compatible selection,
//! anti-silent-downgrade and `ADR-0002` anti-privilege-broadening gates, pre-activation
//! [`DownloadPreview`], policy-bounded [`PinPolicy`], and structured [`UnavailableDiagnosis`]
//! always attaching a safe [`OfflineExportPath`].

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::runtimes::manifest::{
    AbiSpec, Arch, CompatibilityEvidenceKind, EvidenceSeparationReport, RuntimeManifest,
    ServicingStatus, classify_catalog_evidence,
};
use crate::runtimes::{
    AppRuntimeSandbox, ObsoleteRestrictions, OfflineExportPath, PermissionMask, RuntimeError,
    RuntimeVersion, SandboxBuildInput, VersionRange, validate_absolute_path, validate_identifier,
};
pub use crate::runtimes::{UnavailableDiagnosis, UnavailableReason};

/// Host operating system runtime compatibility environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRuntimeEnv {
    pub host_os_version: RuntimeVersion,
    pub host_arch: Arch,
    pub supported_abis: Vec<AbiSpec>,
    pub min_security_floor: u32,
    pub allow_guest_adapters: bool,
    pub block_obsolete_launch: bool,
    pub trusted_pubkeys: Vec<[u8; 32]>,
    pub offline_export_root: String,
}

impl HostRuntimeEnv {
    /// Constructs a standard native `x86_64` host supporting both ABI v1 and ABI v2.
    pub fn default_x86_64(host_os_version: RuntimeVersion, trusted_pubkeys: Vec<[u8; 32]>) -> Self {
        Self {
            host_os_version,
            host_arch: Arch::X86_64,
            supported_abis: vec![AbiSpec::RusticNativeAbiV1, AbiSpec::RusticNativeAbiV2],
            min_security_floor: 1,
            allow_guest_adapters: false,
            block_obsolete_launch: false,
            trusted_pubkeys,
            offline_export_root: String::from("/exports"),
        }
    }

    /// Returns `true` when this host environment supports `abi`.
    pub fn supports_abi(&self, abi: AbiSpec) -> bool {
        self.supported_abis.contains(&abi)
    }
}

/// Explicit runtime version pinning policy subject to servicing and security-floor rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinPolicy {
    pub pinned_version: RuntimeVersion,
    pub reason: String,
    pub min_security_floor: u32,
    pub allow_security_maintenance: bool,
}

impl PinPolicy {
    /// Creates an explicit pin policy allowing `Active` and `SecurityMaintenance` releases that
    /// meet `min_security_floor`.
    pub fn new(pinned_version: RuntimeVersion, reason: &str, min_security_floor: u32) -> Self {
        Self {
            pinned_version,
            reason: reason.to_string(),
            min_security_floor,
            allow_security_maintenance: true,
        }
    }

    /// Validates whether `manifest` may be pinned under `self` and `host` security floors.
    pub fn validate(
        &self,
        m: &RuntimeManifest,
        host: &HostRuntimeEnv,
        req: &AppRuntimeRequirement,
    ) -> Result<(), ResolutionError> {
        let opts = migration_options_for_manifest(m, &[]);
        if m.servicing_status.is_revoked() {
            let msg = format!("Pinned runtime {}@{} is revoked.", m.runtime_id, m.version);
            return Err(ResolutionError::PinRejectedRevoked {
                runtime_id: m.runtime_id.clone(),
                version: m.version,
                diagnosis: boxed_diag(req, host, UnavailableReason::RevokedRelease, msg, opts),
            });
        }
        let required_floor = self.min_security_floor.max(host.min_security_floor);
        if m.security_level < required_floor
            || (m.servicing_status == ServicingStatus::SecurityMaintenance
                && !self.allow_security_maintenance)
        {
            let floor = if m.security_level < required_floor {
                required_floor
            } else {
                required_floor.saturating_add(1)
            };
            return Err(ResolutionError::PinViolatesSecurityFloor {
                runtime_id: m.runtime_id.clone(),
                version: m.version,
                required_floor: floor,
                actual_level: m.security_level,
            });
        }
        if m.servicing_status == ServicingStatus::EndOfSupportObsolete {
            let msg = format!(
                "Pinned runtime {}@{} is end-of-support obsolete.",
                m.runtime_id, m.version
            );
            return Err(ResolutionError::PinRejectedObsolete {
                runtime_id: m.runtime_id.clone(),
                version: m.version,
                diagnosis: boxed_diag(
                    req,
                    host,
                    UnavailableReason::ObsoleteRuntimeRestricted,
                    msg,
                    opts,
                ),
            });
        }
        Ok(())
    }
}

/// Application requirement submitted to [`RuntimeResolver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRuntimeRequirement {
    pub app_id: String,
    pub app_version: RuntimeVersion,
    pub runtime_id: String,
    pub version_range: VersionRange,
    pub required_evidence: CompatibilityEvidenceKind,
    pub current_installed_runtime: Option<RuntimeVersion>,
    pub pin: Option<PinPolicy>,
    pub requested_permissions: PermissionMask,
    pub granted_permissions: PermissionMask,
    pub requested_devices: BTreeSet<String>,
    pub requires_network: bool,
    pub user_data_dir: String,
}

/// Errors returned by [`RuntimeResolver::resolve`] and [`RuntimeResolver::preview_download`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionError {
    SilentDowngradeForbidden {
        current: RuntimeVersion,
        candidate: RuntimeVersion,
    },
    PermissionBroadeningForbidden {
        broadened_grants: Vec<String>,
    },
    PinRejectedRevoked {
        runtime_id: String,
        version: RuntimeVersion,
        diagnosis: Box<UnavailableDiagnosis>,
    },
    PinViolatesSecurityFloor {
        runtime_id: String,
        version: RuntimeVersion,
        required_floor: u32,
        actual_level: u32,
    },
    PinRejectedObsolete {
        runtime_id: String,
        version: RuntimeVersion,
        diagnosis: Box<UnavailableDiagnosis>,
    },
    PinTargetNotFound {
        runtime_id: String,
        version: RuntimeVersion,
        diagnosis: Box<UnavailableDiagnosis>,
    },
    LauncherRecognitionNotCompatibility {
        diagnosis: Box<UnavailableDiagnosis>,
    },
    EvidenceClassMismatch {
        expected: CompatibilityEvidenceKind,
        found: CompatibilityEvidenceKind,
        diagnosis: Box<UnavailableDiagnosis>,
    },
    Unavailable(Box<UnavailableDiagnosis>),
    InvalidManifest(RuntimeError),
    DependencyMissing {
        missing_dep: String,
        diagnosis: Box<UnavailableDiagnosis>,
    },
}

impl ResolutionError {
    /// Returns the structured [`UnavailableDiagnosis`] attached to this error when present.
    pub fn diagnosis(&self) -> Option<&UnavailableDiagnosis> {
        match self {
            Self::PinRejectedRevoked { diagnosis, .. }
            | Self::PinRejectedObsolete { diagnosis, .. }
            | Self::PinTargetNotFound { diagnosis, .. }
            | Self::LauncherRecognitionNotCompatibility { diagnosis }
            | Self::EvidenceClassMismatch { diagnosis, .. }
            | Self::Unavailable(diagnosis)
            | Self::DependencyMissing { diagnosis, .. } => Some(diagnosis),
            Self::SilentDowngradeForbidden { .. }
            | Self::PermissionBroadeningForbidden { .. }
            | Self::PinViolatesSecurityFloor { .. }
            | Self::InvalidManifest(_) => None,
        }
    }
}

impl From<RuntimeError> for ResolutionError {
    fn from(err: RuntimeError) -> Self {
        Self::InvalidManifest(err)
    }
}

impl fmt::Display for ResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(d) = self.diagnosis() {
            return write!(f, "{}: {}", d.reason, d.summary);
        }
        match self {
            Self::SilentDowngradeForbidden { current, candidate } => {
                write!(f, "silent downgrade forbidden: {current} -> {candidate}")
            }
            Self::PermissionBroadeningForbidden { broadened_grants } => {
                write!(f, "permission broadening forbidden: {broadened_grants:?}")
            }
            Self::PinViolatesSecurityFloor {
                runtime_id,
                version,
                required_floor,
                actual_level,
            } => write!(
                f,
                "pin rejected: {runtime_id}@{version} level {actual_level} < floor {required_floor}"
            ),
            Self::InvalidManifest(err) => write!(f, "invalid runtime manifest: {err}"),
            _ => unreachable!("all other variants carry a diagnosis"),
        }
    }
}

impl core::error::Error for ResolutionError {}

/// Pre-activation download, storage delta, servicing, and restriction preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadPreview {
    pub app_id: String,
    pub target_runtime_id: String,
    pub target_version: RuntimeVersion,
    pub missing_runtimes: Vec<(String, RuntimeVersion)>,
    pub already_installed_shared: Vec<(String, RuntimeVersion)>,
    pub total_download_bytes: u64,
    pub storage_delta_bytes: u64,
    pub servicing_status: ServicingStatus,
    pub restrictions: ObsoleteRestrictions,
    pub migration_options: Vec<String>,
    pub offline_export: Option<OfflineExportPath>,
    pub permissions_broadened: bool,
}

/// Complete deterministic resolution result ready for sandboxed activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRuntime {
    pub manifest: RuntimeManifest,
    pub resolved_dependencies: Vec<RuntimeManifest>,
    pub sandbox: AppRuntimeSandbox,
    pub preview: DownloadPreview,
    pub pinned: bool,
    pub permissions_broadened: bool,
    pub tested_support_window: VersionRange,
    pub eos_diagnosis: Option<UnavailableDiagnosis>,
}

/// Deterministic catalog and resolver for versioned native reverse-compatibility runtimes.
#[derive(Clone, Debug, Default)]
pub struct RuntimeResolver {
    catalog: BTreeMap<(String, RuntimeVersion), RuntimeManifest>,
}

impl RuntimeResolver {
    /// Creates an empty [`RuntimeResolver`].
    pub fn new() -> Self {
        Self {
            catalog: BTreeMap::new(),
        }
    }

    /// Verifies cryptographic provenance (Ed25519 + SHA-256) and registers `manifest`.
    pub fn register_manifest(
        &mut self,
        manifest: RuntimeManifest,
        trusted_pubkeys: &[[u8; 32]],
        payload_bytes: Option<&[u8]>,
    ) -> Result<(), RuntimeError> {
        manifest.verify_provenance(trusted_pubkeys, payload_bytes)?;
        self.catalog
            .insert((manifest.runtime_id.clone(), manifest.version), manifest);
        Ok(())
    }

    /// Looks up a registered manifest by `(runtime_id, version)`.
    pub fn get_manifest(
        &self,
        runtime_id: &str,
        version: RuntimeVersion,
    ) -> Option<&RuntimeManifest> {
        self.catalog.get(&(runtime_id.to_string(), version))
    }

    /// Returns a deterministic sorted snapshot of all registered manifests.
    pub fn manifests(&self) -> Vec<RuntimeManifest> {
        self.catalog.values().cloned().collect()
    }

    /// Audits strict separation of native ABI, guest adapter, and launcher-only manifests.
    pub fn evidence_report(&self) -> EvidenceSeparationReport {
        classify_catalog_evidence(&self.manifests())
    }

    /// Computes a pre-activation [`DownloadPreview`] without mutating any store state.
    pub fn preview_download(
        &self,
        req: &AppRuntimeRequirement,
        host: &HostRuntimeEnv,
        already_installed: &BTreeSet<(String, RuntimeVersion)>,
    ) -> Result<DownloadPreview, ResolutionError> {
        Ok(self.resolve(req, host, already_installed)?.preview)
    }

    /// Deterministically resolves the newest supported compatible runtime for `(req, host)`.
    pub fn resolve(
        &self,
        req: &AppRuntimeRequirement,
        host: &HostRuntimeEnv,
        already_installed: &BTreeSet<(String, RuntimeVersion)>,
    ) -> Result<ResolvedRuntime, ResolutionError> {
        validate_requirement(req, host)?;

        let (selected, pinned, eos_diagnosis) = if let Some(ref pin) = req.pin {
            (self.resolve_pinned(req, host, pin)?, true, None)
        } else {
            let (m, eos_diag) = self.resolve_newest(req, host)?;
            (m, false, eos_diag)
        };

        if let Some(current) = req.current_installed_runtime
            && selected.version < current
        {
            return Err(ResolutionError::SilentDowngradeForbidden {
                current,
                candidate: selected.version,
            });
        }

        let mut visited = BTreeSet::new();
        visited.insert((selected.runtime_id.clone(), selected.version));
        let mut resolved_map = BTreeMap::new();
        self.resolve_deps(&selected, req, host, &mut visited, &mut resolved_map)?;
        let resolved_dependencies: Vec<RuntimeManifest> = resolved_map.into_values().collect();

        let sandbox = AppRuntimeSandbox::build(SandboxBuildInput {
            app_id: &req.app_id,
            runtime_id: &selected.runtime_id,
            runtime_version: selected.version,
            servicing_status: selected.servicing_status,
            eos_policy: &selected.eos_policy,
            requested_permissions: &req.requested_permissions,
            granted_permissions: &req.granted_permissions,
            requested_devices: &req.requested_devices,
            requires_network: req.requires_network,
            user_data_dir: &req.user_data_dir,
            export_root: &host.offline_export_root,
        })?;

        let preview = self.build_preview(
            req,
            &selected,
            &resolved_dependencies,
            &sandbox,
            already_installed,
        );
        let tested_support_window = selected.supported_app_versions;

        Ok(ResolvedRuntime {
            manifest: selected,
            resolved_dependencies,
            sandbox,
            preview,
            pinned,
            permissions_broadened: false,
            tested_support_window,
            eos_diagnosis,
        })
    }

    fn resolve_pinned(
        &self,
        req: &AppRuntimeRequirement,
        host: &HostRuntimeEnv,
        pin: &PinPolicy,
    ) -> Result<RuntimeManifest, ResolutionError> {
        let Some(manifest) = self.get_manifest(&req.runtime_id, pin.pinned_version) else {
            let msg = format!(
                "Pinned runtime {}@{} is not in the verified catalog.",
                req.runtime_id, pin.pinned_version
            );
            let opts = self.newer_active_migrations(&req.runtime_id, pin.pinned_version);
            return Err(ResolutionError::PinTargetNotFound {
                runtime_id: req.runtime_id.clone(),
                version: pin.pinned_version,
                diagnosis: boxed_diag(req, host, UnavailableReason::UnavailableRuntime, msg, opts),
            });
        };

        manifest.verify_provenance(&host.trusted_pubkeys, None)?;
        if let Err(reject) = check_compat(manifest, req, host) {
            let opts = migration_options_for_manifest(manifest, &[]);
            return Err(reject.into_error(req, host, opts));
        }
        pin.validate(manifest, host, req)?;
        Ok(manifest.clone())
    }

    fn resolve_newest(
        &self,
        req: &AppRuntimeRequirement,
        host: &HostRuntimeEnv,
    ) -> Result<(RuntimeManifest, Option<UnavailableDiagnosis>), ResolutionError> {
        let mut supported = Vec::new();
        let mut obsolete = Vec::new();
        let mut best_reject: Option<CompatReject> = None;

        for m in self
            .catalog
            .values()
            .filter(|m| m.runtime_id == req.runtime_id)
        {
            m.verify_provenance(&host.trusted_pubkeys, None)?;
            if !req.version_range.contains(m.version) {
                continue;
            }
            if let Err(rej) = check_compat(m, req, host) {
                keep_highest_priority(&mut best_reject, rej);
                continue;
            }
            match m.servicing_status {
                ServicingStatus::Active | ServicingStatus::SecurityMaintenance => supported.push(m),
                ServicingStatus::EndOfSupportObsolete => obsolete.push(m),
                ServicingStatus::Revoked => {
                    keep_highest_priority(&mut best_reject, CompatReject::Revoked(m.version));
                }
            }
        }

        if let Some(best) = supported.into_iter().max_by_key(|m| m.version) {
            return Ok((best.clone(), None));
        }
        if let Some(best_eos) = obsolete.into_iter().max_by_key(|m| m.version) {
            let migrations = migration_options_for_manifest(
                best_eos,
                &self.newer_active_migrations(&req.runtime_id, best_eos.version),
            );
            let msg = format!(
                "Runtime {}@{} is end-of-support (obsolete): restricted with offline export.",
                best_eos.runtime_id, best_eos.version
            );
            let diag = build_diagnosis(
                req,
                host,
                UnavailableReason::ObsoleteRuntimeRestricted,
                msg,
                migrations,
            );
            if host.block_obsolete_launch {
                return Err(ResolutionError::Unavailable(Box::new(diag)));
            }
            return Ok((best_eos.clone(), Some(diag)));
        }

        let extra = self.newer_active_migrations(&req.runtime_id, req.version_range.max);
        if let Some(reject) = best_reject {
            return Err(reject.into_error(req, host, extra));
        }
        let msg = format!(
            "No runtime matching {} ({}) is available in catalog.",
            req.runtime_id, req.version_range
        );
        Err(ResolutionError::Unavailable(boxed_diag(
            req,
            host,
            UnavailableReason::UnavailableRuntime,
            msg,
            extra,
        )))
    }

    fn resolve_deps(
        &self,
        parent: &RuntimeManifest,
        req: &AppRuntimeRequirement,
        host: &HostRuntimeEnv,
        visited: &mut BTreeSet<(String, RuntimeVersion)>,
        resolved: &mut BTreeMap<(String, RuntimeVersion), RuntimeManifest>,
    ) -> Result<(), ResolutionError> {
        for dep in &parent.dependencies {
            let mut active = Vec::new();
            let mut obsolete = Vec::new();
            for m in self.catalog.values() {
                if m.runtime_id != dep.runtime_id || !dep.version_range.contains(m.version) {
                    continue;
                }
                m.verify_provenance(&host.trusted_pubkeys, None)?;
                if m.compatibility_evidence != req.required_evidence
                    || m.compatibility_evidence.is_launcher_recognition_only()
                    || m.arch != host.host_arch
                    || !host.supports_abi(m.abi)
                {
                    continue;
                }
                match m.servicing_status {
                    ServicingStatus::Active | ServicingStatus::SecurityMaintenance => {
                        active.push(m);
                    }
                    ServicingStatus::EndOfSupportObsolete if !host.block_obsolete_launch => {
                        obsolete.push(m);
                    }
                    ServicingStatus::EndOfSupportObsolete | ServicingStatus::Revoked => {}
                }
            }
            let chosen = active
                .into_iter()
                .max_by_key(|m| m.version)
                .or_else(|| obsolete.into_iter().max_by_key(|m| m.version));
            let Some(dep_manifest) = chosen else {
                let dep_desc = format!("{} ({})", dep.runtime_id, dep.version_range);
                let msg = format!(
                    "Required dependency {dep_desc} for {}@{} is unavailable or revoked.",
                    parent.runtime_id, parent.version
                );
                let opts = vec![String::from("Export application user data offline")];
                return Err(ResolutionError::DependencyMissing {
                    missing_dep: dep_desc,
                    diagnosis: boxed_diag(
                        req,
                        host,
                        UnavailableReason::UnavailableRuntime,
                        msg,
                        opts,
                    ),
                });
            };
            let key = (dep_manifest.runtime_id.clone(), dep_manifest.version);
            if visited.insert(key.clone()) {
                resolved.insert(key, dep_manifest.clone());
                self.resolve_deps(dep_manifest, req, host, visited, resolved)?;
            }
        }
        Ok(())
    }

    fn build_preview(
        &self,
        req: &AppRuntimeRequirement,
        selected: &RuntimeManifest,
        deps: &[RuntimeManifest],
        sandbox: &AppRuntimeSandbox,
        already_installed: &BTreeSet<(String, RuntimeVersion)>,
    ) -> DownloadPreview {
        let mut all_needed = BTreeMap::new();
        all_needed.insert((selected.runtime_id.clone(), selected.version), selected);
        for d in deps {
            all_needed.insert((d.runtime_id.clone(), d.version), d);
        }
        let mut missing_runtimes = Vec::new();
        let mut already_installed_shared = Vec::new();
        let (mut total_download_bytes, mut storage_delta_bytes) = (0u64, 0u64);

        for (key, m) in all_needed {
            if already_installed.contains(&key) {
                already_installed_shared.push(key);
            } else {
                total_download_bytes = total_download_bytes.saturating_add(m.download_size_bytes);
                storage_delta_bytes = storage_delta_bytes.saturating_add(m.install_size_bytes);
                missing_runtimes.push(key);
            }
        }
        let extra = self.newer_active_migrations(&selected.runtime_id, selected.version);
        DownloadPreview {
            app_id: req.app_id.clone(),
            target_runtime_id: selected.runtime_id.clone(),
            target_version: selected.version,
            missing_runtimes,
            already_installed_shared,
            total_download_bytes,
            storage_delta_bytes,
            servicing_status: selected.servicing_status,
            restrictions: sandbox.restrictions.clone(),
            migration_options: migration_options_for_manifest(selected, &extra),
            offline_export: sandbox.offline_export.clone(),
            permissions_broadened: false,
        }
    }

    fn newer_active_migrations(&self, runtime_id: &str, after: RuntimeVersion) -> Vec<String> {
        self.catalog
            .values()
            .filter(|m| {
                m.runtime_id == runtime_id
                    && m.version > after
                    && m.servicing_status.allows_standard_pin()
                    && m.compatibility_evidence.establishes_native_compat()
            })
            .map(|m| {
                format!(
                    "Upgrade to supported runtime {}@{} ({})",
                    m.runtime_id,
                    m.version,
                    m.servicing_status.as_str()
                )
            })
            .collect()
    }
}

enum CompatReject {
    LauncherOnly,
    EvidenceMismatch(CompatibilityEvidenceKind),
    Revoked(RuntimeVersion),
    WrongArch(Arch),
    WrongAbi(AbiSpec),
    WindowMismatch(VersionRange),
}

impl CompatReject {
    const fn priority(&self) -> u8 {
        match self {
            Self::LauncherOnly => 0,
            Self::EvidenceMismatch(_) => 1,
            Self::Revoked(_) => 2,
            Self::WrongArch(_) => 3,
            Self::WrongAbi(_) => 4,
            Self::WindowMismatch(_) => 5,
        }
    }

    fn into_error(
        self,
        req: &AppRuntimeRequirement,
        host: &HostRuntimeEnv,
        opts: Vec<String>,
    ) -> ResolutionError {
        let (reason, msg) = match &self {
            Self::LauncherOnly => (
                UnavailableReason::LauncherRecognitionRejected,
                format!(
                    "Runtime {} carries launcher recognition only.",
                    req.runtime_id
                ),
            ),
            Self::EvidenceMismatch(found) => (
                UnavailableReason::EvidenceClassMismatch,
                format!(
                    "Runtime {} has {found}; required {}.",
                    req.runtime_id, req.required_evidence
                ),
            ),
            Self::Revoked(v) => (
                UnavailableReason::RevokedRelease,
                format!(
                    "Runtime {}@{v} is revoked; offline export only.",
                    req.runtime_id
                ),
            ),
            Self::WrongArch(arch) => (
                UnavailableReason::IncompatibleArchitecture,
                format!(
                    "Runtime {} targets {arch}; host is {}.",
                    req.runtime_id, host.host_arch
                ),
            ),
            Self::WrongAbi(abi) => (
                UnavailableReason::IncompatibleAbi,
                format!(
                    "Runtime {} needs {abi}; host OS is {}.",
                    req.runtime_id, host.host_os_version
                ),
            ),
            Self::WindowMismatch(win) => (
                UnavailableReason::UnsupportedAppVersionWindow,
                format!(
                    "App {}@{} outside {} window {win}.",
                    req.app_id, req.app_version, req.runtime_id
                ),
            ),
        };
        let diagnosis = Box::new(build_diagnosis(req, host, reason, msg, opts));
        match self {
            Self::LauncherOnly => {
                ResolutionError::LauncherRecognitionNotCompatibility { diagnosis }
            }
            Self::EvidenceMismatch(found) => ResolutionError::EvidenceClassMismatch {
                expected: req.required_evidence,
                found,
                diagnosis,
            },
            _ => ResolutionError::Unavailable(diagnosis),
        }
    }
}

fn keep_highest_priority(slot: &mut Option<CompatReject>, candidate: CompatReject) {
    if slot
        .as_ref()
        .is_none_or(|cur| candidate.priority() < cur.priority())
    {
        *slot = Some(candidate);
    }
}

fn check_compat(
    m: &RuntimeManifest,
    req: &AppRuntimeRequirement,
    host: &HostRuntimeEnv,
) -> Result<(), CompatReject> {
    if m.compatibility_evidence.is_launcher_recognition_only() {
        return Err(CompatReject::LauncherOnly);
    }
    if m.compatibility_evidence != req.required_evidence {
        return Err(CompatReject::EvidenceMismatch(m.compatibility_evidence));
    }
    if m.arch != host.host_arch {
        return Err(CompatReject::WrongArch(m.arch));
    }
    if !host.supports_abi(m.abi) {
        return Err(CompatReject::WrongAbi(m.abi));
    }
    if !req.version_range.contains(m.version) || !m.supported_app_versions.contains(req.app_version)
    {
        return Err(CompatReject::WindowMismatch(m.supported_app_versions));
    }
    Ok(())
}

fn validate_requirement(
    req: &AppRuntimeRequirement,
    host: &HostRuntimeEnv,
) -> Result<(), ResolutionError> {
    validate_identifier(&req.app_id, "app_id")?;
    validate_identifier(&req.runtime_id, "runtime_id")?;
    validate_absolute_path(&req.user_data_dir)?;
    if !req.version_range.is_valid() {
        return Err(ResolutionError::InvalidManifest(
            RuntimeError::InvalidVersionRange,
        ));
    }
    req.requested_permissions.validate()?;
    req.granted_permissions.validate()?;
    let broadened = req
        .granted_permissions
        .broadened_relative_to(&req.requested_permissions);
    if !broadened.is_empty() {
        return Err(ResolutionError::PermissionBroadeningForbidden {
            broadened_grants: broadened,
        });
    }
    if req.required_evidence.is_launcher_recognition_only() {
        return Err(CompatReject::LauncherOnly.into_error(
            req,
            host,
            vec![String::from("Request NativeAbiVerified")],
        ));
    }
    if req.required_evidence.establishes_guest_compat() && !host.allow_guest_adapters {
        let diag = build_diagnosis(
            req,
            host,
            UnavailableReason::EvidenceClassMismatch,
            String::from("Guest domain adapters are separated and disabled on native host."),
            vec![String::from(
                "Use NativeAbiVerified or export user data offline",
            )],
        );
        return Err(ResolutionError::EvidenceClassMismatch {
            expected: CompatibilityEvidenceKind::NativeAbiVerified,
            found: CompatibilityEvidenceKind::GuestDomainAdapter,
            diagnosis: Box::new(diag),
        });
    }
    Ok(())
}

fn boxed_diag(
    req: &AppRuntimeRequirement,
    host: &HostRuntimeEnv,
    reason: UnavailableReason,
    summary: String,
    opts: Vec<String>,
) -> Box<UnavailableDiagnosis> {
    Box::new(build_diagnosis(req, host, reason, summary, opts))
}

pub(crate) fn build_diagnosis(
    req: &AppRuntimeRequirement,
    host: &HostRuntimeEnv,
    reason: UnavailableReason,
    summary: String,
    migration_options: Vec<String>,
) -> UnavailableDiagnosis {
    UnavailableDiagnosis::build(
        &req.app_id,
        &req.runtime_id,
        &req.user_data_dir,
        &host.offline_export_root,
        reason,
        summary,
        migration_options,
    )
}

fn migration_options_for_manifest(manifest: &RuntimeManifest, extra: &[String]) -> Vec<String> {
    let mut opts = Vec::new();
    if let Some(ref target) = manifest.eos_policy.recommended_migration_target {
        opts.push(format!("Migrate to {target}"));
    }
    for item in extra {
        if !opts.contains(item) {
            opts.push(item.clone());
        }
    }
    if manifest.servicing_status.is_obsolete() || manifest.servicing_status.is_revoked() {
        opts.push(String::from(
            "Export application user data offline to rustic-open-archive-v1+json",
        ));
    }
    opts
}
