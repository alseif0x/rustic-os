// SPDX-License-Identifier: Apache-2.0
//! Versioned Native Reverse-Compatibility Runtimes (`rustic-versioned-runtimes-v1`, `#341`).
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, 0% AI Clean Edition safe implementation of:
//! - Ed25519 + SHA-256 signed [`RuntimeManifest`] descriptors with explicit
//!   [`CompatibilityEvidenceKind`] separation (native ABI vs guest adapter vs launcher-only).
//! - Deterministic newest-compatible [`RuntimeResolver`] preventing silent downgrades and
//!   `ADR-0002` permission broadening, with [`DownloadPreview`], [`PinPolicy`], and structured
//!   [`UnavailableDiagnosis`] always attaching an [`OfflineExportPath`].
//! - Per-app sandbox isolation ([`AppIsolationProfile`] / [`AppRuntimeSandbox`]) and automatic
//!   hardened [`ObsoleteRestrictions`] for `EndOfSupportObsolete` runtimes.
//! - Refcounted shared [`RuntimeStore`] with safe orphan GC, host OS upgrades preserving user
//!   data digests and independent permissions, failed-migration rollback, and storage/latency
//!   [`RuntimeMetricsReport`].

pub mod gc;
pub mod manifest;
pub mod resolver;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub use gc::{
    AppLaunchReceipt, GcReport, HostUpgradeReport, InstalledAppState, MigrationRollbackReport,
    RuntimeMetricsReport, RuntimeStore, StoreSnapshot, StoredRuntime, export_raw_user_data_offline,
};
pub use manifest::{
    AbiSpec, Arch, CompatibilityEvidenceKind, EndOfSupportPolicy, EvidenceSeparationReport,
    RuntimeDep, RuntimeManifest, RuntimeProvenance, ServicingStatus, classify_catalog_evidence,
    launcher_recognition_establishes_compat,
};
pub use resolver::{
    AppRuntimeRequirement, DownloadPreview, HostRuntimeEnv, PinPolicy, ResolutionError,
    ResolvedRuntime, RuntimeResolver,
};

/// Canonical schema version tag for versioned native reverse-compatibility runtimes (`#341`).
pub const VERSIONED_RUNTIMES_SCHEMA: &str = "rustic-versioned-runtimes-v1";

/// Maximum UTF-8 byte length of a runtime, publisher, or application identifier.
pub const MAX_RUNTIME_ID_LEN: usize = 64;

/// Maximum number of direct runtime dependencies allowed in a single [`RuntimeManifest`].
pub const MAX_RUNTIME_DEPS: usize = 32;

/// Maximum number of user files tracked per installed application in [`RuntimeStore`].
pub const MAX_APP_USER_FILES: usize = 256;

const FORBIDDEN_COARSE_TOKENS: [&str; 6] = ["*", "all", "total", "low", "medium", "high"];

/// Numeric semantic version `(major, minor, patch)` for runtimes, applications, and host OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuntimeVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl RuntimeVersion {
    /// Constructs a numeric `(major, minor, patch)` version tuple.
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Returns the numeric `(major, minor, patch)` tuple representation.
    pub const fn as_tuple(self) -> (u32, u32, u32) {
        (self.major, self.minor, self.patch)
    }

    /// Parses a dotted numeric version (`major.minor` or `major.minor.patch`).
    pub fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts.next()?.parse::<u32>().ok()?;
        let patch = match parts.next() {
            Some(p) => p.parse::<u32>().ok()?,
            None => 0,
        };
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl From<(u32, u32, u32)> for RuntimeVersion {
    fn from((major, minor, patch): (u32, u32, u32)) -> Self {
        Self::new(major, minor, patch)
    }
}

impl fmt::Display for RuntimeVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Inclusive version compatibility window (`min..=max`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VersionRange {
    pub min: RuntimeVersion,
    pub max: RuntimeVersion,
}

impl VersionRange {
    /// Creates an inclusive `min..=max` version window.
    pub const fn inclusive(min: RuntimeVersion, max: RuntimeVersion) -> Self {
        Self { min, max }
    }

    /// Returns `true` when `min <= max`.
    pub const fn is_valid(self) -> bool {
        if self.min.major != self.max.major {
            self.min.major < self.max.major
        } else if self.min.minor != self.max.minor {
            self.min.minor < self.max.minor
        } else {
            self.min.patch <= self.max.patch
        }
    }

    /// Returns `true` when `version` lies inclusively inside `min..=max`.
    pub fn contains(self, version: RuntimeVersion) -> bool {
        self.is_valid() && version >= self.min && version <= self.max
    }
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..={}", self.min, self.max)
    }
}

/// Concrete `ADR-0002` resource/action permission set.
///
/// Rejects coarse permission tiers (`*`, `all`, `total`, `low`, `medium`, `high`) and `/vault`
/// overrides fail-closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PermissionMask {
    grants: BTreeSet<(String, String)>,
}

impl PermissionMask {
    /// Creates an empty concrete permission mask (least privilege).
    pub fn new() -> Self {
        Self {
            grants: BTreeSet::new(),
        }
    }

    /// Adds a concrete `(resource, action)` entry after fail-closed `ADR-0002` validation.
    pub fn grant(&mut self, resource: &str, action: &str) -> Result<(), RuntimeError> {
        validate_permission_entry(resource, action)?;
        self.grants
            .insert((resource.to_string(), action.to_string()));
        Ok(())
    }

    /// Builder-style helper returning `Self` with one validated `(resource, action)` added.
    pub fn with_grant(mut self, resource: &str, action: &str) -> Result<Self, RuntimeError> {
        self.grant(resource, action)?;
        Ok(self)
    }

    /// Returns the sorted set of concrete `(resource, action)` entries.
    pub fn entries(&self) -> &BTreeSet<(String, String)> {
        &self.grants
    }

    /// Returns `true` when no permissions are declared.
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Re-validates every stored entry fail-closed against `ADR-0002` constraints.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        for (resource, action) in &self.grants {
            validate_permission_entry(resource, action)?;
        }
        Ok(())
    }

    /// Returns `true` when every entry in `self` is contained inside `allowed`.
    pub fn is_subset_of(&self, allowed: &Self) -> bool {
        self.grants.is_subset(&allowed.grants)
    }

    /// Returns sorted `resource:action` strings present in `self` that broaden beyond `requested`.
    pub fn broadened_relative_to(&self, requested: &Self) -> Vec<String> {
        self.grants
            .difference(&requested.grants)
            .map(|(res, act)| format!("{res}:{act}"))
            .collect()
    }

    /// Returns `true` if `self` adds any permission absent from `requested`.
    pub fn broadens(&self, requested: &Self) -> bool {
        !self.is_subset_of(requested)
    }

    /// Returns the intersection of two concrete permission masks.
    pub fn intersect(&self, other: &Self) -> Self {
        Self {
            grants: self.grants.intersection(&other.grants).cloned().collect(),
        }
    }
}

/// Hardened runtime restrictions applied automatically to obsolete/revoked runtimes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObsoleteRestrictions {
    pub network_restricted: bool,
    pub device_passthrough_restricted: bool,
    pub readonly_runtime_mount: bool,
    pub offline_export_offered: bool,
    pub warning_banner: Option<String>,
}

impl ObsoleteRestrictions {
    /// Standard restrictions for an `Active` or `SecurityMaintenance` shared runtime.
    pub fn standard() -> Self {
        Self {
            network_restricted: false,
            device_passthrough_restricted: false,
            readonly_runtime_mount: true,
            offline_export_offered: false,
            warning_banner: None,
        }
    }

    /// Derives mandatory restrictions from [`ServicingStatus`] and [`EndOfSupportPolicy`].
    pub fn for_servicing_status(status: ServicingStatus, eos: &EndOfSupportPolicy) -> Self {
        match status {
            ServicingStatus::Active | ServicingStatus::SecurityMaintenance => Self::standard(),
            ServicingStatus::EndOfSupportObsolete => Self {
                network_restricted: true,
                device_passthrough_restricted: true,
                readonly_runtime_mount: true,
                offline_export_offered: true,
                warning_banner: Some(if eos.sunset_notice.is_empty() {
                    String::from(
                        "Runtime is end-of-support (obsolete): network and device passthrough \
                         are restricted; offline open-format export is available.",
                    )
                } else {
                    eos.sunset_notice.clone()
                }),
            },
            ServicingStatus::Revoked => Self {
                network_restricted: true,
                device_passthrough_restricted: true,
                readonly_runtime_mount: true,
                offline_export_offered: true,
                warning_banner: Some(String::from(
                    "Runtime release is revoked and refused for launch; use offline export only.",
                )),
            },
        }
    }
}

/// Safe offline user-data export path that never executes an unsupported or revoked runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineExportPath {
    pub app_id: String,
    pub source_user_data_dir: String,
    pub export_destination: String,
    pub open_format: String,
    pub executes_runtime: bool,
    pub reason: String,
}

impl OfflineExportPath {
    /// Builds an [`OfflineExportPath`] guaranteed to have `executes_runtime == false`.
    pub fn build(
        export_root: &str,
        app_id: &str,
        source_user_data_dir: &str,
        reason: &str,
    ) -> Self {
        let root = export_root.trim_end_matches('/');
        let root = if root.is_empty() { "/exports" } else { root };
        Self {
            app_id: app_id.to_string(),
            source_user_data_dir: source_user_data_dir.to_string(),
            export_destination: format!("{root}/{app_id}-offline-export.open-bundle"),
            open_format: String::from("rustic-open-archive-v1+json"),
            executes_runtime: false,
            reason: reason.to_string(),
        }
    }
}

/// Verified receipt produced when exporting app user data offline without executing its runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineExportReceipt {
    pub export_path: OfflineExportPath,
    pub exported_files: BTreeMap<String, Vec<u8>>,
    pub open_bundle_bytes: Vec<u8>,
    pub bundle_sha256: [u8; 32],
    pub runtime_executed: bool,
    pub file_count: usize,
    pub total_bytes: u64,
}

/// Structured reason classifying why a runtime could not be launched normally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnavailableReason {
    UnavailableRuntime,
    RevokedRelease,
    IncompatibleArchitecture,
    ObsoleteRuntimeRestricted,
    LauncherRecognitionRejected,
    EvidenceClassMismatch,
    IncompatibleAbi,
    UnsupportedAppVersionWindow,
}

impl UnavailableReason {
    /// Canonical lowercase wire token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnavailableRuntime => "unavailable_runtime",
            Self::RevokedRelease => "revoked_release",
            Self::IncompatibleArchitecture => "incompatible_architecture",
            Self::ObsoleteRuntimeRestricted => "obsolete_runtime_restricted",
            Self::LauncherRecognitionRejected => "launcher_recognition_rejected",
            Self::EvidenceClassMismatch => "evidence_class_mismatch",
            Self::IncompatibleAbi => "incompatible_abi",
            Self::UnsupportedAppVersionWindow => "unsupported_app_version_window",
        }
    }
}

impl fmt::Display for UnavailableReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured diagnosis always pairing migration guidance with a safe [`OfflineExportPath`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnavailableDiagnosis {
    pub app_id: String,
    pub runtime_id: String,
    pub reason: UnavailableReason,
    pub summary: String,
    pub migration_options: Vec<String>,
    pub offline_export: OfflineExportPath,
}

impl UnavailableDiagnosis {
    /// Builds a structured diagnosis always attaching an [`OfflineExportPath`] that never
    /// executes any runtime.
    pub fn build(
        app_id: &str,
        runtime_id: &str,
        user_data_dir: &str,
        export_root: &str,
        reason: UnavailableReason,
        summary: String,
        mut migration_options: Vec<String>,
    ) -> Self {
        if migration_options.is_empty() {
            migration_options.push(String::from(
                "Export user data to open format offline without executing the runtime",
            ));
        }
        let offline_export = OfflineExportPath::build(export_root, app_id, user_data_dir, &summary);
        Self {
            app_id: app_id.to_string(),
            runtime_id: runtime_id.to_string(),
            reason,
            summary,
            migration_options,
            offline_export,
        }
    }
}

/// Per-application isolation envelope even when multiple apps share one read-only runtime image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppIsolationProfile {
    pub app_id: String,
    pub state_dir: String,
    pub writable_dirs: Vec<String>,
    pub runtime_mount_dir: String,
    pub readonly_runtime_mount: bool,
    pub device_allowlist: BTreeSet<String>,
    pub credential_namespace: String,
    pub network_namespace: String,
    pub network_allowed: bool,
    pub per_app_isolated: bool,
}

impl AppIsolationProfile {
    /// Verifies strict mutual isolation between two application profiles, including when both
    /// mount the exact same shared read-only runtime directory.
    pub fn verify_isolated_from(&self, other: &Self) -> bool {
        if self.app_id == other.app_id
            || !self.per_app_isolated
            || !other.per_app_isolated
            || !self.readonly_runtime_mount
            || !other.readonly_runtime_mount
        {
            return false;
        }
        if paths_overlap(&self.state_dir, &other.state_dir) {
            return false;
        }
        if self.credential_namespace == other.credential_namespace
            || self.network_namespace == other.network_namespace
        {
            return false;
        }
        if !self.device_allowlist.is_disjoint(&other.device_allowlist) {
            return false;
        }
        for w_self in &self.writable_dirs {
            if is_forbidden_writable_root(w_self)
                || paths_overlap(w_self, &self.runtime_mount_dir)
                || paths_overlap(w_self, &other.state_dir)
                || paths_overlap(w_self, &other.runtime_mount_dir)
            {
                return false;
            }
            for w_other in &other.writable_dirs {
                if paths_overlap(w_self, w_other) {
                    return false;
                }
            }
        }
        for w_other in &other.writable_dirs {
            if is_forbidden_writable_root(w_other)
                || paths_overlap(w_other, &other.runtime_mount_dir)
                || paths_overlap(w_other, &self.state_dir)
            {
                return false;
            }
        }
        true
    }
}

/// Inputs used to construct an [`AppRuntimeSandbox`].
pub struct SandboxBuildInput<'a> {
    pub app_id: &'a str,
    pub runtime_id: &'a str,
    pub runtime_version: RuntimeVersion,
    pub servicing_status: ServicingStatus,
    pub eos_policy: &'a EndOfSupportPolicy,
    pub requested_permissions: &'a PermissionMask,
    pub granted_permissions: &'a PermissionMask,
    pub requested_devices: &'a BTreeSet<String>,
    pub requires_network: bool,
    pub user_data_dir: &'a str,
    pub export_root: &'a str,
}

/// Verified per-app sandbox binding a concrete app to a versioned read-only runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRuntimeSandbox {
    pub app_id: String,
    pub runtime_id: String,
    pub runtime_version: RuntimeVersion,
    pub servicing_status: ServicingStatus,
    pub isolation: AppIsolationProfile,
    pub effective_permissions: PermissionMask,
    pub permissions_broadened: bool,
    pub restrictions: ObsoleteRestrictions,
    pub offline_export: Option<OfflineExportPath>,
}

impl AppRuntimeSandbox {
    /// Builds and validates a strictly isolated [`AppRuntimeSandbox`].
    ///
    /// - Refuses `ServicingStatus::Revoked` completely (`RevokedRuntimeLaunchForbidden`).
    /// - Verifies `granted_permissions` never broaden beyond `requested_permissions`.
    /// - Enforces per-app state, writable directories, credentials, network, and devices.
    /// - Automatically applies hardened [`ObsoleteRestrictions`] and attaches an
    ///   [`OfflineExportPath`] for `EndOfSupportObsolete` runtimes.
    pub fn build(input: SandboxBuildInput<'_>) -> Result<Self, RuntimeError> {
        validate_identifier(input.app_id, "app_id")?;
        validate_identifier(input.runtime_id, "runtime_id")?;
        validate_absolute_path(input.user_data_dir)?;
        if is_forbidden_writable_root(input.user_data_dir) {
            return Err(RuntimeError::InvalidPath);
        }

        if input.servicing_status == ServicingStatus::Revoked {
            return Err(RuntimeError::RevokedRuntimeLaunchForbidden);
        }

        input.requested_permissions.validate()?;
        input.granted_permissions.validate()?;
        if input
            .granted_permissions
            .broadens(input.requested_permissions)
        {
            return Err(RuntimeError::PermissionBroadeningForbidden);
        }

        let restrictions =
            ObsoleteRestrictions::for_servicing_status(input.servicing_status, input.eos_policy);
        let runtime_mount_dir = format!("/runtimes/{}/{}", input.runtime_id, input.runtime_version);
        let state_dir = format!("/var/apps/{}/state", input.app_id);
        let cache_dir = format!("/var/apps/{}/tmp", input.app_id);
        let writable_dirs = vec![input.user_data_dir.to_string(), cache_dir];

        for w in &writable_dirs {
            if paths_overlap(w, &runtime_mount_dir) {
                return Err(RuntimeError::IsolationViolation(
                    "writable directory overlaps read-only runtime mount",
                ));
            }
        }

        let device_allowlist = if restrictions.device_passthrough_restricted {
            BTreeSet::new()
        } else {
            input.requested_devices.clone()
        };

        let network_allowed = input.requires_network && !restrictions.network_restricted;

        let isolation = AppIsolationProfile {
            app_id: input.app_id.to_string(),
            state_dir,
            writable_dirs,
            runtime_mount_dir,
            readonly_runtime_mount: true,
            device_allowlist,
            credential_namespace: format!("cred://app/{}", input.app_id),
            network_namespace: format!("netns://app/{}", input.app_id),
            network_allowed,
            per_app_isolated: true,
        };

        let effective_permissions = input
            .requested_permissions
            .intersect(input.granted_permissions);

        let offline_export = if restrictions.offline_export_offered {
            Some(OfflineExportPath::build(
                input.export_root,
                input.app_id,
                input.user_data_dir,
                "end-of-support obsolete runtime: offline open-format export available",
            ))
        } else {
            None
        };

        Ok(Self {
            app_id: input.app_id.to_string(),
            runtime_id: input.runtime_id.to_string(),
            runtime_version: input.runtime_version,
            servicing_status: input.servicing_status,
            isolation,
            effective_permissions,
            permissions_broadened: false,
            restrictions,
            offline_export,
        })
    }
}

/// Errors returned by runtime manifest validation, sandbox enforcement, and store operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuntimeError {
    InvalidIdentifier(&'static str),
    UnsupportedSchemaVersion,
    InvalidVersionRange,
    InvalidPath,
    InvalidPermissionScope,
    PermissionBroadeningForbidden,
    UntrustedSigner,
    InvalidSignature,
    ManifestDigestMismatch,
    ContentDigestMismatch,
    TooManyDependencies,
    InvalidEosPolicy,
    RevokedRuntimeLaunchForbidden,
    LauncherRecognitionNotCompatibility,
    GuestEvidenceNotNative,
    EvidenceClassMismatch,
    IsolationViolation(&'static str),
    AppNotFound,
    RuntimeNotFound,
    SnapshotNotFound,
    HostDowngradeForbidden,
    OfflineExportViolation,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier(field) => write!(f, "invalid runtime identifier: {field}"),
            Self::UnsupportedSchemaVersion => {
                write!(
                    f,
                    "unsupported runtime schema version (expected {VERSIONED_RUNTIMES_SCHEMA})"
                )
            }
            Self::InvalidVersionRange => f.write_str("invalid version range: min > max"),
            Self::InvalidPath => f.write_str("invalid or forbidden filesystem path"),
            Self::InvalidPermissionScope => {
                f.write_str("invalid or coarse ADR-0002 permission scope")
            }
            Self::PermissionBroadeningForbidden => {
                f.write_str("runtime activation attempted to broaden ADR-0002 app permissions")
            }
            Self::UntrustedSigner => f.write_str("runtime manifest signer key is not trusted"),
            Self::InvalidSignature => f.write_str("runtime manifest Ed25519 signature invalid"),
            Self::ManifestDigestMismatch => f.write_str("runtime manifest SHA-256 digest mismatch"),
            Self::ContentDigestMismatch => f.write_str("runtime payload SHA-256 digest mismatch"),
            Self::TooManyDependencies => f.write_str("runtime manifest exceeds dependency limit"),
            Self::InvalidEosPolicy => f.write_str("invalid end-of-support policy invariants"),
            Self::RevokedRuntimeLaunchForbidden => {
                f.write_str("revoked runtime launch refused; offline export only")
            }
            Self::LauncherRecognitionNotCompatibility => {
                f.write_str("launcher recognition never establishes runtime compatibility")
            }
            Self::GuestEvidenceNotNative => {
                f.write_str("guest domain adapter evidence cannot satisfy native ABI requirement")
            }
            Self::EvidenceClassMismatch => {
                f.write_str("runtime compatibility evidence class does not match requirement")
            }
            Self::IsolationViolation(detail) => write!(f, "per-app isolation violation: {detail}"),
            Self::AppNotFound => f.write_str("application is not installed in runtime store"),
            Self::RuntimeNotFound => f.write_str("runtime is not installed in runtime store"),
            Self::SnapshotNotFound => f.write_str("runtime store snapshot not found"),
            Self::HostDowngradeForbidden => f.write_str("silent host OS downgrade is forbidden"),
            Self::OfflineExportViolation => {
                f.write_str("offline export must never execute a runtime")
            }
        }
    }
}

impl core::error::Error for RuntimeError {}

pub(crate) fn validate_identifier(raw: &str, field: &'static str) -> Result<(), RuntimeError> {
    if raw.is_empty() || raw.len() > MAX_RUNTIME_ID_LEN {
        return Err(RuntimeError::InvalidIdentifier(field));
    }
    let valid = raw.bytes().enumerate().all(|(idx, b)| {
        let alnum = b.is_ascii_alphanumeric();
        let sep = matches!(b, b'-' | b'_' | b'.');
        if idx == 0 { alnum } else { alnum || sep }
    });
    if !valid || raw.contains("..") {
        return Err(RuntimeError::InvalidIdentifier(field));
    }
    Ok(())
}

pub(crate) fn validate_absolute_path(path: &str) -> Result<(), RuntimeError> {
    if path.len() < 2
        || !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains('\0')
    {
        return Err(RuntimeError::InvalidPath);
    }
    for segment in path[1..].split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(RuntimeError::InvalidPath);
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(RuntimeError::InvalidPath);
        }
    }
    Ok(())
}

pub(crate) fn validate_relative_user_path(path: &str) -> Result<(), RuntimeError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains('\0')
    {
        return Err(RuntimeError::InvalidPath);
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(RuntimeError::InvalidPath);
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(RuntimeError::InvalidPath);
        }
    }
    Ok(())
}

pub(crate) fn is_forbidden_writable_root(path: &str) -> bool {
    matches!(path, "/vault" | "/var/pkg" | "/runtimes" | "/etc")
        || path.starts_with("/vault/")
        || path.starts_with("/var/pkg/")
        || path.starts_with("/runtimes/")
        || path.starts_with("/etc/")
}

pub(crate) fn paths_overlap(a: &str, b: &str) -> bool {
    a == b
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
        || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_permission_entry(resource: &str, action: &str) -> Result<(), RuntimeError> {
    if resource.is_empty()
        || action.is_empty()
        || resource.len() > 128
        || action.len() > 64
        || !resource
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        || !action
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(RuntimeError::InvalidPermissionScope);
    }
    let res_low = resource.to_ascii_lowercase();
    let act_low = action.to_ascii_lowercase();
    if FORBIDDEN_COARSE_TOKENS.contains(&res_low.as_str())
        || FORBIDDEN_COARSE_TOKENS.contains(&act_low.as_str())
        || res_low == "/vault"
        || res_low.starts_with("/vault/")
        || res_low.contains('*')
        || act_low.contains('*')
    {
        return Err(RuntimeError::InvalidPermissionScope);
    }
    Ok(())
}
