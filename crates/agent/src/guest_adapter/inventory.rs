// SPDX-License-Identifier: Apache-2.0
//! Full recorded app-domain inventory across `Linux` (Firefox/Wayland), `Windows` (Wine),
//! `macOS` (Darling), `Android` (Waydroid), and `iOS` (`touchHLE`), split cleanly into
//! `Detection`, `Launch`, `ObjectAccess`, `SemanticControl`, and `Verification`, with
//! explicit mock vs booted-QEMU vs physical-hardware evidence markers.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::GUEST_ADAPTER_SCHEMA;

/// All five compatibility App-Domains tracked by RusticOS (`M101`–`M110`, `#367`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuestAppDomain {
    Linux,
    Windows,
    MacOs,
    Android,
    Ios,
}

impl GuestAppDomain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Android => "android",
            Self::Ios => "ios",
        }
    }

    pub const fn runtime_label(self) -> &'static str {
        match self {
            Self::Linux => "Firefox/Wayland (Linux App-Domain VM, M101-M103)",
            Self::Windows => "Wine (Windows App-Domain Prefixes, M104)",
            Self::MacOs => "Darling (macOS App-Domain Prefixes, M106)",
            Self::Android => "Waydroid (Android App-Domain Profiles, M108)",
            Self::Ios => "touchHLE + Darling Simulator (iOS App-Domain, M110)",
        }
    }
}

/// Five distinct lifecycle stages evaluated per app domain (`#367`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppDomainStage {
    Detection,
    Launch,
    ObjectAccess,
    SemanticControl,
    Verification,
}

impl AppDomainStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detection => "detection",
            Self::Launch => "launch",
            Self::ObjectAccess => "object_access",
            Self::SemanticControl => "semantic_control",
            Self::Verification => "verification",
        }
    }
}

/// Honest verification evidence tier (never conflating mock fixtures with QEMU or bare metal).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceTier {
    HostMockFixture,
    BootedQemuVm,
    PhysicalHardware,
    Untested,
}

impl EvidenceTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostMockFixture => "host_mock_fixture",
            Self::BootedQemuVm => "booted_qemu_vm",
            Self::PhysicalHardware => "physical_hardware",
            Self::Untested => "untested",
        }
    }
}

/// Support posture for a `(domain, stage)` cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StageSupportStatus {
    Supported,
    NarrowFixtureOnly,
    UnsupportedManualFallback,
    BlockedExternalRuntime,
}

impl StageSupportStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::NarrowFixtureOnly => "narrow_fixture_only",
            Self::UnsupportedManualFallback => "unsupported_manual_fallback",
            Self::BlockedExternalRuntime => "blocked_external_runtime",
        }
    }
}

/// Recorded inventory entry for one `(GuestAppDomain, AppDomainStage)` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppDomainInventoryEntry {
    pub schema_version: String,
    pub domain: GuestAppDomain,
    pub runtime_backend: String,
    pub stage: AppDomainStage,
    pub status: StageSupportStatus,
    pub evidence_tier: EvidenceTier,
    pub notes: String,
}

fn entry(
    domain: GuestAppDomain,
    stage: AppDomainStage,
    status: StageSupportStatus,
    evidence_tier: EvidenceTier,
    notes: &str,
) -> AppDomainInventoryEntry {
    AppDomainInventoryEntry {
        schema_version: String::from(GUEST_ADAPTER_SCHEMA),
        domain,
        runtime_backend: String::from(domain.runtime_label()),
        stage,
        status,
        evidence_tier,
        notes: String::from(notes),
    }
}

/// Returns the complete 25-cell (`5 domains x 5 stages`) recorded RusticOS app-domain inventory.
pub fn recorded_app_domain_inventory() -> Vec<AppDomainInventoryEntry> {
    use AppDomainStage::{Detection, Launch, ObjectAccess, SemanticControl, Verification};
    use EvidenceTier::{BootedQemuVm, HostMockFixture, Untested};
    use GuestAppDomain::{Android, Ios, Linux, MacOs, Windows};
    use StageSupportStatus::{
        BlockedExternalRuntime, NarrowFixtureOnly, Supported, UnsupportedManualFallback,
    };

    vec![
        // Linux (Firefox / Wayland + document fixture)
        entry(
            Linux,
            Detection,
            Supported,
            BootedQemuVm,
            "app-vm-srv reports Linux App-Domain VM status, Wayland readiness, and Firefox availability",
        ),
        entry(
            Linux,
            Launch,
            Supported,
            BootedQemuVm,
            "apps.launch dispatches typed launch command into isolated Linux VM (M101-M103)",
        ),
        entry(
            Linux,
            ObjectAccess,
            NarrowFixtureOnly,
            HostMockFixture,
            "Approved ObjectShareBinding exposes single scoped document without broader host mount",
        ),
        entry(
            Linux,
            SemanticControl,
            NarrowFixtureOnly,
            HostMockFixture,
            "LinuxGuestAdapter narrow document RPC pinned to (guest_instance_id, session_id, revision)",
        ),
        entry(
            Linux,
            Verification,
            NarrowFixtureOnly,
            HostMockFixture,
            "SHA-256 content digest & revision check verify open/read/anchored-edit outcomes",
        ),
        // Windows (Wine)
        entry(
            Windows,
            Detection,
            Supported,
            BootedQemuVm,
            "apps.wine_prefixes reports isolated Wine prefix inventory and DXVK flag (M104)",
        ),
        entry(
            Windows,
            Launch,
            Supported,
            HostMockFixture,
            "Scoped Wine prefix launch command validated via app_domain_wine broker state",
        ),
        entry(
            Windows,
            ObjectAccess,
            UnsupportedManualFallback,
            HostMockFixture,
            "No automatic Wine host mount expansion; user shares explicit file copy manually",
        ),
        entry(
            Windows,
            SemanticControl,
            UnsupportedManualFallback,
            Untested,
            "No semantic Win32/UIA guest bridge in Wave 4; refuses silent input injection",
        ),
        entry(
            Windows,
            Verification,
            BlockedExternalRuntime,
            Untested,
            "Requires external Wine runtime bundle and booted Windows fixture verification",
        ),
        // macOS (Darling)
        entry(
            MacOs,
            Detection,
            Supported,
            BootedQemuVm,
            "apps.mac_prefixes reports isolated Darling prefix inventory and GUI availability (M106)",
        ),
        entry(
            MacOs,
            Launch,
            Supported,
            HostMockFixture,
            "Scoped Darling prefix launch queued via app_domain_mac RBus contract",
        ),
        entry(
            MacOs,
            ObjectAccess,
            UnsupportedManualFallback,
            HostMockFixture,
            "Manual scoped file transfer only; no automatic Darling root filesystem sharing",
        ),
        entry(
            MacOs,
            SemanticControl,
            UnsupportedManualFallback,
            Untested,
            "No semantic Cocoa/AX guest bridge in Wave 4; returns manual alternative",
        ),
        entry(
            MacOs,
            Verification,
            BlockedExternalRuntime,
            Untested,
            "Requires external Darling runtime bundle; physical macOS host remains untested",
        ),
        // Android (Waydroid)
        entry(
            Android,
            Detection,
            Supported,
            BootedQemuVm,
            "apps.android_profiles reports isolated Waydroid profile inventory and ABI (M108)",
        ),
        entry(
            Android,
            Launch,
            Supported,
            HostMockFixture,
            "Scoped Waydroid profile launch validated via app_domain_android RBus contract",
        ),
        entry(
            Android,
            ObjectAccess,
            UnsupportedManualFallback,
            HostMockFixture,
            "Explicit user document share only; never mounts host home or /vault into Waydroid",
        ),
        entry(
            Android,
            SemanticControl,
            UnsupportedManualFallback,
            Untested,
            "No AccessibilityService/ADB guest bridge in Wave 4; refuses desktop capture downgrade",
        ),
        entry(
            Android,
            Verification,
            BlockedExternalRuntime,
            Untested,
            "Requires external Waydroid system/vendor image outside Apache-2.0 base tree",
        ),
        // iOS (touchHLE)
        entry(
            Ios,
            Detection,
            Supported,
            BootedQemuVm,
            "apps.ios_prefixes reports isolated touchHLE / Darling simulator prefix state (M110)",
        ),
        entry(
            Ios,
            Launch,
            Supported,
            HostMockFixture,
            "Scoped touchHLE prefix launch validated via app_domain_ios RBus contract",
        ),
        entry(
            Ios,
            ObjectAccess,
            UnsupportedManualFallback,
            HostMockFixture,
            "Manual sandboxed bundle import only; zero host-root mount exposure",
        ),
        entry(
            Ios,
            SemanticControl,
            UnsupportedManualFallback,
            Untested,
            "No UIKit semantic adapter in Wave 4; refuses synthetic coordinate injection",
        ),
        entry(
            Ios,
            Verification,
            BlockedExternalRuntime,
            Untested,
            "Requires external user-supplied IPA fixture and physical/simulator validation",
        ),
    ]
}
