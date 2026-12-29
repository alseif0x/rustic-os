// SPDX-License-Identifier: Apache-2.0
//! Honest [`BackendClassifier`] and [`CompatibilityReport`] for Disposable Ghost Apps (`#270`).
//!
//! Strictly refuses to claim unconfined native execution of foreign binaries and ALWAYS records
//! `cow_alone_is_not_process_isolation: true`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::GHOST_APPS_SCHEMA_VERSION;

/// Package or executable artifact format inspected by [`BackendClassifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PackageFormat {
    RusticPkgV1,
    RusticPkgV2,
    WasiComponent,
    LinuxElf,
    LinuxAppImage,
    WindowsPe,
    MacOsAppBundle,
    AndroidApk,
    AndroidAab,
    IosIpa,
    Unknown,
}

impl PackageFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RusticPkgV1 => "rustic_pkg_v1",
            Self::RusticPkgV2 => "rustic_pkg_v2",
            Self::WasiComponent => "wasi_component",
            Self::LinuxElf => "linux_elf",
            Self::LinuxAppImage => "linux_appimage",
            Self::WindowsPe => "windows_pe",
            Self::MacOsAppBundle => "macos_app_bundle",
            Self::AndroidApk => "android_apk",
            Self::AndroidAab => "android_aab",
            Self::IosIpa => "ios_ipa",
            Self::Unknown => "unknown",
        }
    }
}

/// Execution isolation backend classified for a candidate Ghost App (`#270`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionBackend {
    NativeRustic,
    WasiSandboxed,
    LinuxAppDomain,
    WindowsAppDomain,
    MacOsAppDomain,
    AndroidAppDomain,
    IosAppDomain,
}

impl ExecutionBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeRustic => "native_rustic",
            Self::WasiSandboxed => "wasi_sandboxed",
            Self::LinuxAppDomain => "linux_app_domain",
            Self::WindowsAppDomain => "windows_app_domain",
            Self::MacOsAppDomain => "macos_app_domain",
            Self::AndroidAppDomain => "android_app_domain",
            Self::IosAppDomain => "ios_app_domain",
        }
    }

    /// Returns `true` for foreign OS backends that strictly require a VM/App-Domain sandbox
    /// and MUST NEVER fall back to unconfined native execution.
    pub const fn is_foreign_app_domain(self) -> bool {
        matches!(
            self,
            Self::LinuxAppDomain
                | Self::WindowsAppDomain
                | Self::MacOsAppDomain
                | Self::AndroidAppDomain
                | Self::IosAppDomain
        )
    }
}

/// Honest maturity level reported for each backend classification (`#270`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackendMaturity {
    Verified,
    Experimental,
    Unavailable,
}

impl BackendMaturity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Experimental => "experimental",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Host/guest availability of isolated execution backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendAvailability {
    pub host_arch: String,
    pub native_rustic_sandbox: bool,
    pub wasi_sandbox: bool,
    pub linux_app_domain_vm: bool,
    pub windows_app_domain_vm: bool,
    pub macos_app_domain_vm: bool,
    pub android_app_domain_vm: bool,
    pub ios_app_domain_vm: bool,
    pub arm_binary_translator: bool,
}

impl BackendAvailability {
    /// Conservative default on x86_64: native Ring-3 capability sandbox and WASI sandbox
    /// available; foreign App-Domain VMs disabled unless explicitly provisioned.
    pub fn default_x86_64() -> Self {
        Self {
            host_arch: "x86_64".to_string(),
            native_rustic_sandbox: true,
            wasi_sandbox: true,
            linux_app_domain_vm: false,
            windows_app_domain_vm: false,
            macos_app_domain_vm: false,
            android_app_domain_vm: false,
            ios_app_domain_vm: false,
            arm_binary_translator: false,
        }
    }

    /// Returns `true` when the isolation layer required for `backend` is genuinely active.
    pub const fn has_isolation_for(&self, backend: ExecutionBackend) -> bool {
        match backend {
            ExecutionBackend::NativeRustic => self.native_rustic_sandbox,
            ExecutionBackend::WasiSandboxed => self.wasi_sandbox,
            ExecutionBackend::LinuxAppDomain => self.linux_app_domain_vm,
            ExecutionBackend::WindowsAppDomain => self.windows_app_domain_vm,
            ExecutionBackend::MacOsAppDomain => self.macos_app_domain_vm,
            ExecutionBackend::AndroidAppDomain => self.android_app_domain_vm,
            ExecutionBackend::IosAppDomain => self.ios_app_domain_vm,
        }
    }
}

/// Package metadata inspected by [`BackendClassifier::classify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageClassificationInput {
    pub package_name: String,
    pub format: PackageFormat,
    pub arch: String,
    pub provenance_label: String,
    pub signed_and_trusted: bool,
    pub fairplay_drm_encrypted: bool,
    pub requires_arm64_uikit: bool,
}

/// Structured honest compatibility report returned before or instead of launching a Ghost App.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibilityReport {
    pub schema_version: String,
    pub package_name: String,
    pub format: PackageFormat,
    pub arch: String,
    pub provenance_label: String,
    pub recommended_backend: Option<ExecutionBackend>,
    pub maturity: BackendMaturity,
    pub can_launch_ghost: bool,
    pub required_isolation_present: bool,
    /// Explicit architectural invariant: `RusticFS` CoW alone is NEVER process/VM isolation.
    pub cow_alone_is_not_process_isolation: bool,
    /// Explicit architectural invariant: foreign binaries NEVER fall back to unconfined native execution.
    pub unconfined_native_fallback_allowed: bool,
    pub blockers: Vec<String>,
    pub honest_notes: Vec<String>,
}

/// Stateless honest classifier determining whether a package can safely run as a Ghost App.
pub struct BackendClassifier;

impl BackendClassifier {
    /// Classifies `input` against `avail`, reporting concrete blockers and honest maturity
    /// without ever fabricating native compatibility for foreign or unsupported binaries.
    pub fn classify(
        input: &PackageClassificationInput,
        avail: &BackendAvailability,
    ) -> CompatibilityReport {
        let mut blockers = Vec::new();
        let mut honest_notes = vec![
            "RusticFS CoW branch isolates filesystem state only; process/VM isolation is separately required.".to_string(),
        ];

        let arch = input.arch.trim().to_ascii_lowercase();
        let host_arch = avail.host_arch.trim().to_ascii_lowercase();

        if input.package_name.trim().is_empty() {
            blockers.push("package_name must be non-empty".to_string());
        }

        let (backend, base_maturity) = match input.format {
            PackageFormat::RusticPkgV1 | PackageFormat::RusticPkgV2 => {
                if arch != host_arch && arch != "noarch" {
                    blockers.push(format!(
                        "native RusticOS package arch '{arch}' does not match host '{host_arch}'"
                    ));
                }
                if !input.signed_and_trusted {
                    blockers.push(
                        "RusticOS package is unsigned or signed by an untrusted key".to_string(),
                    );
                }
                (
                    Some(ExecutionBackend::NativeRustic),
                    BackendMaturity::Verified,
                )
            }
            PackageFormat::WasiComponent => {
                if arch != "wasm32" && arch != "noarch" {
                    blockers.push(format!(
                        "WASI component expects wasm32/noarch arch, found '{arch}'"
                    ));
                }
                honest_notes.push(
                    "WASI component runs strictly inside capability-constrained WASI sandbox."
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::WasiSandboxed),
                    BackendMaturity::Verified,
                )
            }
            PackageFormat::LinuxElf | PackageFormat::LinuxAppImage => {
                if arch != host_arch && arch != "noarch" && !avail.arm_binary_translator {
                    blockers.push(format!(
                        "Linux binary arch '{arch}' needs matching host or binary translator"
                    ));
                }
                honest_notes.push(
                    "Foreign Linux binary requires isolated LinuxAppDomain VM (no unconfined native execution)."
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::LinuxAppDomain),
                    BackendMaturity::Experimental,
                )
            }
            PackageFormat::WindowsPe => {
                if arch != "x86_64" && arch != "x86" && arch != "i386" {
                    blockers.push(format!(
                        "Windows PE arch '{arch}' is not supported by x86/x86_64 Wine App-Domain"
                    ));
                }
                honest_notes.push(
                    "Windows PE runs only inside isolated WindowsAppDomain (Wine/VM), never natively."
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::WindowsAppDomain),
                    BackendMaturity::Experimental,
                )
            }
            PackageFormat::MacOsAppBundle => {
                if arch != "x86_64" {
                    blockers.push(format!(
                        "macOS Darling App-Domain currently targets x86_64 only; found '{arch}'"
                    ));
                }
                honest_notes.push(
                    "macOS bundle requires isolated MacOsAppDomain (Darling/VM); Cocoa/Metal apps may be unsupported."
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::MacOsAppDomain),
                    BackendMaturity::Experimental,
                )
            }
            PackageFormat::AndroidApk => {
                if matches!(arch.as_str(), "arm64" | "aarch64" | "armv7")
                    && !avail.arm_binary_translator
                {
                    blockers.push(format!(
                        "Android APK arch '{arch}' requires ARM translator (libndk_translation/libhoudini)"
                    ));
                }
                honest_notes.push(
                    "Android APK requires isolated AndroidAppDomain (Waydroid/VM, FOSS/no-GMS)."
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::AndroidAppDomain),
                    BackendMaturity::Experimental,
                )
            }
            PackageFormat::AndroidAab => {
                blockers.push(
                    "Android App Bundle (.aab) requires offline bundletool split conversion before launch"
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::AndroidAppDomain),
                    BackendMaturity::Unavailable,
                )
            }
            PackageFormat::IosIpa => {
                if input.fairplay_drm_encrypted {
                    blockers.push(
                        "iOS .ipa is FairPlay DRM encrypted (cryptid != 0) and cannot be decrypted or launched"
                            .to_string(),
                    );
                }
                if input.requires_arm64_uikit || arch == "arm64" || arch == "aarch64" {
                    blockers.push(
                        "modern ARM64 UIKit/SwiftUI/Metal .ipa is unsupported (experimental scope is legacy armv7 touchHLE / x86_64 simulator)"
                            .to_string(),
                    );
                }
                honest_notes.push(
                    "iOS .ipa requires isolated IosAppDomain (touchHLE/Darling VM); never runs natively."
                        .to_string(),
                );
                (
                    Some(ExecutionBackend::IosAppDomain),
                    BackendMaturity::Experimental,
                )
            }
            PackageFormat::Unknown => {
                blockers
                    .push("unrecognized package format; refusing unconfined execution".to_string());
                (None, BackendMaturity::Unavailable)
            }
        };

        let required_isolation_present = match backend {
            Some(b) => {
                let present = avail.has_isolation_for(b);
                if !present {
                    blockers.push(format!(
                        "required isolation backend '{}' is not available on this host",
                        b.as_str()
                    ));
                }
                present
            }
            None => false,
        };

        let maturity = if !required_isolation_present || !blockers.is_empty() {
            if matches!(base_maturity, BackendMaturity::Unavailable) || !required_isolation_present
            {
                BackendMaturity::Unavailable
            } else {
                base_maturity
            }
        } else {
            base_maturity
        };

        let can_launch_ghost =
            backend.is_some() && required_isolation_present && blockers.is_empty();

        CompatibilityReport {
            schema_version: GHOST_APPS_SCHEMA_VERSION.to_string(),
            package_name: input.package_name.clone(),
            format: input.format,
            arch,
            provenance_label: input.provenance_label.clone(),
            recommended_backend: backend,
            maturity,
            can_launch_ghost,
            required_isolation_present,
            cow_alone_is_not_process_isolation: true,
            unconfined_native_fallback_allowed: false,
            blockers,
            honest_notes,
        }
    }
}
