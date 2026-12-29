// SPDX-License-Identifier: Apache-2.0
//! Published [`LiveEvolutionSupportTable`] (`#340`):
//! honestly separates stateless/stateful user-space services, compositor handover,
//! FLR-capable device resets, cooperative process migration, and kernel/firmware updates
//! requiring a planned reboot.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::LIVE_EVOLUTION_SCHEMA_VERSION;

/// System component categories explicitly classified by [`LiveEvolutionSupportTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvolutionComponentClass {
    StatelessUserSpaceService,
    StatefulUserSpaceService,
    CompositorSession,
    FlrCapableDeviceDriver,
    CooperativeUserProcess,
    NonFlrHardwareDevice,
    KernelAndFirmware,
}

impl EvolutionComponentClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StatelessUserSpaceService => "stateless_user_space_service",
            Self::StatefulUserSpaceService => "stateful_user_space_service",
            Self::CompositorSession => "compositor_session",
            Self::FlrCapableDeviceDriver => "flr_capable_device_driver",
            Self::CooperativeUserProcess => "cooperative_user_process",
            Self::NonFlrHardwareDevice => "non_flr_hardware_device",
            Self::KernelAndFirmware => "kernel_and_firmware",
        }
    }
}

/// Supported evolution / handover mechanism for each [`EvolutionComponentClass`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LiveHandoverMode {
    HotHandover,
    VersionedStatefulHandover,
    CompositorSurfaceHandover,
    FlrDeviceResetAndRebind,
    CooperativeProcessMigration,
    PlannedRebootRequired,
}

impl LiveHandoverMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotHandover => "hot_handover",
            Self::VersionedStatefulHandover => "versioned_stateful_handover",
            Self::CompositorSurfaceHandover => "compositor_surface_handover",
            Self::FlrDeviceResetAndRebind => "flr_device_reset_and_rebind",
            Self::CooperativeProcessMigration => "cooperative_process_migration",
            Self::PlannedRebootRequired => "planned_reboot_required",
        }
    }
}

/// One row of the published [`LiveEvolutionSupportTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupportTableEntry {
    pub category: EvolutionComponentClass,
    pub mode: LiveHandoverMode,
    pub live_handover_supported: bool,
    pub requires_reboot: bool,
    pub requires_state_schema_match: bool,
    pub requires_grant_revalidation: bool,
    pub preserves_open_apps: bool,
    pub honest_boundary_note: String,
}

/// Published support boundary table documenting exactly what can evolve live vs requires reboot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveEvolutionSupportTable {
    pub schema_version: String,
    pub entries: Vec<SupportTableEntry>,
}

impl LiveEvolutionSupportTable {
    /// Returns the authoritative published `#340` support table.
    pub fn published() -> Self {
        Self {
            schema_version: LIVE_EVOLUTION_SCHEMA_VERSION.to_string(),
            entries: vec![
                SupportTableEntry {
                    category: EvolutionComponentClass::StatelessUserSpaceService,
                    mode: LiveHandoverMode::HotHandover,
                    live_handover_supported: true,
                    requires_reboot: false,
                    requires_state_schema_match: false,
                    requires_grant_revalidation: true,
                    preserves_open_apps: true,
                    honest_boundary_note: String::from(
                        "Stateless user-space services quiesce, drain pending requests, bump handle_gen, revalidate ADR-0002 grants, and cut over without closing apps.",
                    ),
                },
                SupportTableEntry {
                    category: EvolutionComponentClass::StatefulUserSpaceService,
                    mode: LiveHandoverMode::VersionedStatefulHandover,
                    live_handover_supported: true,
                    requires_reboot: false,
                    requires_state_schema_match: true,
                    requires_grant_revalidation: true,
                    preserves_open_apps: true,
                    honest_boundary_note: String::from(
                        "Stateful user-space services export bounded versioned state; incompatible major schema falls back to MaintenanceWindowFallback while keeping apps open.",
                    ),
                },
                SupportTableEntry {
                    category: EvolutionComponentClass::CompositorSession,
                    mode: LiveHandoverMode::CompositorSurfaceHandover,
                    live_handover_supported: true,
                    requires_reboot: false,
                    requires_state_schema_match: true,
                    requires_grant_revalidation: true,
                    preserves_open_apps: true,
                    honest_boundary_note: String::from(
                        "Compositor handover transfers surface ownership with zero surface leaks while preserving ADR-0007 800 ms hardware-only Trusted System Prompt boundaries.",
                    ),
                },
                SupportTableEntry {
                    category: EvolutionComponentClass::FlrCapableDeviceDriver,
                    mode: LiveHandoverMode::FlrDeviceResetAndRebind,
                    live_handover_supported: true,
                    requires_reboot: false,
                    requires_state_schema_match: true,
                    requires_grant_revalidation: true,
                    preserves_open_apps: true,
                    honest_boundary_note: String::from(
                        "Supported only for PCIe functions advertising hardware FLR; Bus Master is disabled and FLR completes before candidate driver rebind.",
                    ),
                },
                SupportTableEntry {
                    category: EvolutionComponentClass::CooperativeUserProcess,
                    mode: LiveHandoverMode::CooperativeProcessMigration,
                    live_handover_supported: true,
                    requires_reboot: false,
                    requires_state_schema_match: true,
                    requires_grant_revalidation: true,
                    preserves_open_apps: true,
                    honest_boundary_note: String::from(
                        "Cooperative user processes checkpoint bounded app state explicitly; arbitrary uncooperative binary live-migration is not claimed.",
                    ),
                },
                SupportTableEntry {
                    category: EvolutionComponentClass::NonFlrHardwareDevice,
                    mode: LiveHandoverMode::PlannedRebootRequired,
                    live_handover_supported: false,
                    requires_reboot: true,
                    requires_state_schema_match: false,
                    requires_grant_revalidation: true,
                    preserves_open_apps: false,
                    honest_boundary_note: String::from(
                        "Hardware devices without PCIe FLR or safe reset cannot be live-evolved; escalated honestly to planned reboot.",
                    ),
                },
                SupportTableEntry {
                    category: EvolutionComponentClass::KernelAndFirmware,
                    mode: LiveHandoverMode::PlannedRebootRequired,
                    live_handover_supported: false,
                    requires_reboot: true,
                    requires_state_schema_match: false,
                    requires_grant_revalidation: true,
                    preserves_open_apps: false,
                    honest_boundary_note: String::from(
                        "Ring-0 kernel, microcode, and system firmware updates are staged safely and applied on planned reboot; live kernel patching is not claimed.",
                    ),
                },
            ],
        }
    }

    /// Looks up the published policy entry for `category`.
    pub fn entry_for(&self, category: EvolutionComponentClass) -> Option<&SupportTableEntry> {
        self.entries.iter().find(|entry| entry.category == category)
    }
}
