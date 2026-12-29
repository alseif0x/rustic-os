// SPDX-License-Identifier: Apache-2.0
//! Adaptive Core profiles, capability inventory, per-app overrides, and protected
//! essential service definitions (`#268`).
#![forbid(unsafe_code)]

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::AdaptiveCoreError;

/// Stable versioned schema identifier for `#268` Adaptive Core policy snapshots & harness reports.
pub const ADAPTIVE_CORE_SCHEMA_VERSION: &str = "continuum-adaptive-core-v1";

/// Non-negotiable minimum CPU progress floor (`5%`) guaranteed to background workloads
/// so compilers, indexing, and maintenance jobs never starve under foreground contention.
pub const ANTI_STARVATION_FLOOR_PCT: u8 = 5;

/// Availability classification for an individual resource-control knob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlSupport {
    /// Enforced directly by existing Ring-0 primitives or userspace services.
    Supported,
    /// Cooperative userspace approximation only; no hardware/kernel hard enforcement.
    PartialSimulated,
    /// Absent in the current platform/kernel; must be reported honestly as unavailable.
    Unsupported,
}

impl ControlSupport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::PartialSimulated => "partial_simulated",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One audited entry inside [`ControlCapabilityInventory`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlCapability {
    pub control_id: String,
    pub layer: &'static str,
    pub support: ControlSupport,
    pub mechanism: String,
    /// Explicitly records that this inventory documents existing capability boundaries
    /// BEFORE proposing any kernel change.
    pub proposes_kernel_change: bool,
}

/// Explicit inventory of supported vs unsupported resource controls audited before
/// proposing any kernel change (`#268`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlCapabilityInventory {
    pub schema_version: String,
    pub audited_before_kernel_change: bool,
    pub hardware_power_telemetry_attached: bool,
    pub hardware_thermal_telemetry_attached: bool,
    pub entries: Vec<ControlCapability>,
}

impl ControlCapabilityInventory {
    /// Builds the honest RusticOS v7 resource-control inventory for the attached hardware
    /// telemetry configuration.
    pub fn rusticos_v7_default(
        hardware_power_telemetry_attached: bool,
        hardware_thermal_telemetry_attached: bool,
    ) -> Self {
        let power_support = if hardware_power_telemetry_attached {
            ControlSupport::Supported
        } else {
            ControlSupport::Unsupported
        };
        let thermal_support = if hardware_thermal_telemetry_attached {
            ControlSupport::Supported
        } else {
            ControlSupport::Unsupported
        };

        let entries = vec![
            ControlCapability {
                control_id: "cpu.sched_class".to_string(),
                layer: "kernel_ring0",
                support: ControlSupport::Supported,
                mechanism: "CONTROL::SCHED_SET_CLASS (Interactive/Normal/Background, >=5% floor)"
                    .to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "mem.stats_and_pressure".to_string(),
                layer: "kernel_ring0",
                support: ControlSupport::Supported,
                mechanism: "CONTROL::MEM_STATS + CONTROL::PRESSURE_WAIT (4 pressure levels)"
                    .to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "mem.emergency_reserve".to_string(),
                layer: "kernel_ring0",
                support: ControlSupport::Supported,
                mechanism: "FrameAllocator bounded reserve (min(16 MiB, total/16))".to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "audio.buffer_quantum".to_string(),
                layer: "userspace_service",
                support: ControlSupport::Supported,
                mechanism: "audio service quantum tuning (64..=512 frames)".to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "jobs.cooperative_pause_throttle".to_string(),
                layer: "userspace_service",
                support: ControlSupport::Supported,
                mechanism: "supervisor/RBus job pause, resume, and concurrency caps".to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "power.hardware_watt_telemetry".to_string(),
                layer: "hardware_telemetry",
                support: power_support,
                mechanism: if hardware_power_telemetry_attached {
                    "ACPI EC / RAPL verified power telemetry".to_string()
                } else {
                    "unavailable: no verified hardware power meter attached".to_string()
                },
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "thermal.hardware_die_sensor".to_string(),
                layer: "hardware_telemetry",
                support: thermal_support,
                mechanism: if hardware_thermal_telemetry_attached {
                    "CPU DTS / ACPI thermal zone sensor".to_string()
                } else {
                    "unavailable: no verified hardware thermal sensor attached".to_string()
                },
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "gpu.vram_hard_cap".to_string(),
                layer: "hardware_driver",
                support: ControlSupport::Unsupported,
                mechanism: "unsupported: VirtIO-GPU has no per-process hardware VRAM cgroup"
                    .to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "io.nvme_per_process_iops_cgroup".to_string(),
                layer: "kernel_ring0",
                support: ControlSupport::Unsupported,
                mechanism: "unsupported: block layer has no hardware IOPS cgroup isolator"
                    .to_string(),
                proposes_kernel_change: false,
            },
            ControlCapability {
                control_id: "net.per_process_traffic_shaper".to_string(),
                layer: "userspace_service",
                support: ControlSupport::PartialSimulated,
                mechanism: "cooperative userspace rate limits only; no NIC hardware QoS queue"
                    .to_string(),
                proposes_kernel_change: false,
            },
        ];

        Self {
            schema_version: ADAPTIVE_CORE_SCHEMA_VERSION.to_string(),
            audited_before_kernel_change: true,
            hardware_power_telemetry_attached,
            hardware_thermal_telemetry_attached,
            entries,
        }
    }

    /// Looks up the support classification for `control_id`.
    pub fn support_for(&self, control_id: &str) -> Option<ControlSupport> {
        self.entries
            .iter()
            .find(|c| c.control_id == control_id)
            .map(|c| c.support)
    }

    /// Returns `true` iff `control_id` is marked [`ControlSupport::Supported`].
    pub fn is_supported(&self, control_id: &str) -> bool {
        self.support_for(control_id) == Some(ControlSupport::Supported)
    }

    /// Lists all controls currently marked [`ControlSupport::Supported`].
    pub fn supported_controls(&self) -> Vec<&ControlCapability> {
        self.entries
            .iter()
            .filter(|c| c.support == ControlSupport::Supported)
            .collect()
    }

    /// Lists all controls currently marked [`ControlSupport::Unsupported`].
    pub fn unsupported_controls(&self) -> Vec<&ControlCapability> {
        self.entries
            .iter()
            .filter(|c| c.support == ControlSupport::Unsupported)
            .collect()
    }
}

/// First-class Adaptive Core workload and power profiles (`#268`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdaptiveProfile {
    Balanced,
    Music,
    Gaming,
    Builds,
    Inference,
    Calls,
    LowBattery,
    IdleMaintenance,
}

impl AdaptiveProfile {
    pub const ALL: [Self; 8] = [
        Self::Balanced,
        Self::Music,
        Self::Gaming,
        Self::Builds,
        Self::Inference,
        Self::Calls,
        Self::LowBattery,
        Self::IdleMaintenance,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Music => "music",
            Self::Gaming => "gaming",
            Self::Builds => "builds",
            Self::Inference => "inference",
            Self::Calls => "calls",
            Self::LowBattery => "low_battery",
            Self::IdleMaintenance => "idle_maintenance",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim() {
            "balanced" | "Balanced" => Some(Self::Balanced),
            "music" | "Music" => Some(Self::Music),
            "gaming" | "Gaming" => Some(Self::Gaming),
            "builds" | "Builds" => Some(Self::Builds),
            "inference" | "Inference" => Some(Self::Inference),
            "calls" | "Calls" => Some(Self::Calls),
            "low_battery" | "low-battery" | "LowBattery" => Some(Self::LowBattery),
            "idle_maintenance" | "idle-maintenance" | "IdleMaintenance" => {
                Some(Self::IdleMaintenance)
            }
            _ => None,
        }
    }
}

/// Scheduling class mirror aligned 1:1 with `rustic_abi::runtime::SCHED_CLASS_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WorkloadSchedClass {
    Interactive = 0,
    Normal = 1,
    Background = 2,
}

impl WorkloadSchedClass {
    pub const fn as_abi_word(self) -> u64 {
        self as u64
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Normal => "normal",
            Self::Background => "background",
        }
    }
}

/// Essential services that Adaptive Core MUST NEVER starve, pause, or demote below
/// `Interactive` priority (`#268`, `ADR-0007`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtectedEssentialService {
    InputPipeline,
    AudioRealtime,
    ThermalSafety,
    Adr0007TrustedPrompts,
    SupervisorControl,
}

impl ProtectedEssentialService {
    pub const ALL: [Self; 5] = [
        Self::InputPipeline,
        Self::AudioRealtime,
        Self::ThermalSafety,
        Self::Adr0007TrustedPrompts,
        Self::SupervisorControl,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputPipeline => "input_pipeline",
            Self::AudioRealtime => "audio_realtime",
            Self::ThermalSafety => "thermal_safety",
            Self::Adr0007TrustedPrompts => "adr0007_trusted_prompts",
            Self::SupervisorControl => "supervisor_control",
        }
    }
}

/// Concrete tunable settings applied by an [`AdaptiveProfile`] and fully restorable
/// on device disconnect, workload crash, or session cancellation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfileKnobs {
    pub profile: AdaptiveProfile,
    /// Audio service buffer quantum in PCM frames (`64..=512`).
    pub audio_buffer_frames: u32,
    /// Class for real-time audio & active call streams (always `Interactive`).
    pub audio_sched_class: WorkloadSchedClass,
    /// Class for hardware input, compositor, and `ADR-0007` prompts (always `Interactive`).
    pub input_sched_class: WorkloadSchedClass,
    /// Class assigned to compiler build jobs.
    pub build_sched_class: WorkloadSchedClass,
    /// Class assigned to local inference jobs.
    pub inference_sched_class: WorkloadSchedClass,
    /// Upper CPU cap (`%`) applied to throttled background jobs (always `>= 5%`).
    pub background_cpu_cap_pct: u8,
    /// Soft memory ceiling (`%` of non-reserve RAM) for background workloads before pausing.
    pub background_mem_soft_cap_pct: u8,
    /// Whether heavy background inference should pause when latency-sensitive audio/calls run.
    pub pause_heavy_inference_on_latency_mode: bool,
    /// Whether opportunistic idle maintenance jobs are permitted to run.
    pub allow_idle_maintenance: bool,
    /// Whether power-efficiency P-state hint is requested when hardware power control exists.
    pub prefer_efficiency_pstate: bool,
    /// Maximum target CPU thermal ceiling (Celsius) used when thermal telemetry is present.
    pub thermal_ceiling_c: u8,
}

impl ProfileKnobs {
    /// Deterministic baseline settings for each of the 8 [`AdaptiveProfile`] variants.
    pub const fn for_profile(profile: AdaptiveProfile) -> Self {
        match profile {
            AdaptiveProfile::Balanced => Self {
                profile,
                audio_buffer_frames: 256,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Background,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: 35,
                background_mem_soft_cap_pct: 60,
                pause_heavy_inference_on_latency_mode: false,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: false,
                thermal_ceiling_c: 88,
            },
            AdaptiveProfile::Music => Self {
                profile,
                audio_buffer_frames: 64,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Background,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: 10,
                background_mem_soft_cap_pct: 35,
                pause_heavy_inference_on_latency_mode: true,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: false,
                thermal_ceiling_c: 84,
            },
            AdaptiveProfile::Gaming => Self {
                profile,
                audio_buffer_frames: 128,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Background,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: 10,
                background_mem_soft_cap_pct: 30,
                pause_heavy_inference_on_latency_mode: true,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: false,
                thermal_ceiling_c: 86,
            },
            AdaptiveProfile::Builds => Self {
                profile,
                audio_buffer_frames: 256,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Normal,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: 25,
                background_mem_soft_cap_pct: 70,
                pause_heavy_inference_on_latency_mode: false,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: false,
                thermal_ceiling_c: 88,
            },
            AdaptiveProfile::Inference => Self {
                profile,
                audio_buffer_frames: 256,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Background,
                inference_sched_class: WorkloadSchedClass::Normal,
                background_cpu_cap_pct: 20,
                background_mem_soft_cap_pct: 75,
                pause_heavy_inference_on_latency_mode: false,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: false,
                thermal_ceiling_c: 86,
            },
            AdaptiveProfile::Calls => Self {
                profile,
                audio_buffer_frames: 128,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Background,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: 10,
                background_mem_soft_cap_pct: 35,
                pause_heavy_inference_on_latency_mode: true,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: false,
                thermal_ceiling_c: 84,
            },
            AdaptiveProfile::LowBattery => Self {
                profile,
                audio_buffer_frames: 512,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Background,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: ANTI_STARVATION_FLOOR_PCT,
                background_mem_soft_cap_pct: 30,
                pause_heavy_inference_on_latency_mode: true,
                allow_idle_maintenance: false,
                prefer_efficiency_pstate: true,
                thermal_ceiling_c: 78,
            },
            AdaptiveProfile::IdleMaintenance => Self {
                profile,
                audio_buffer_frames: 512,
                audio_sched_class: WorkloadSchedClass::Interactive,
                input_sched_class: WorkloadSchedClass::Interactive,
                build_sched_class: WorkloadSchedClass::Normal,
                inference_sched_class: WorkloadSchedClass::Background,
                background_cpu_cap_pct: 60,
                background_mem_soft_cap_pct: 70,
                pause_heavy_inference_on_latency_mode: false,
                allow_idle_maintenance: true,
                prefer_efficiency_pstate: true,
                thermal_ceiling_c: 82,
            },
        }
    }

    /// Validates non-negotiable safety and anti-starvation invariants.
    pub fn validate(&self) -> Result<(), AdaptiveCoreError> {
        if self.background_cpu_cap_pct < ANTI_STARVATION_FLOOR_PCT
            || self.background_cpu_cap_pct > 100
        {
            return Err(AdaptiveCoreError::AntiStarvationViolation);
        }
        if self.audio_sched_class != WorkloadSchedClass::Interactive
            || self.input_sched_class != WorkloadSchedClass::Interactive
        {
            return Err(AdaptiveCoreError::ProtectedServiceCannotBeDowngraded);
        }
        Ok(())
    }
}

/// Explicit per-app scheduling and profile override configured by the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppOverride {
    pub app_id: String,
    pub forced_sched_class: Option<WorkloadSchedClass>,
    /// Minimum CPU progress percentage guaranteed to this app (`5..=100`).
    pub min_cpu_floor_pct: u8,
    pub preferred_profile: Option<AdaptiveProfile>,
    /// Prevents cooperative pausing during non-emergency modes (never overrides thermal/memory emergency).
    pub exempt_from_pause: bool,
    pub reason: String,
}

impl AppOverride {
    /// Fail-closed validation rejecting empty IDs, coarse `ADR-0002` tier keywords,
    /// attempts to downgrade essential services, or floors below `5%`.
    pub fn validate(&self) -> Result<(), AdaptiveCoreError> {
        let trimmed = self.app_id.trim();
        if trimmed.is_empty() {
            return Err(AdaptiveCoreError::InvalidOverride(
                "app_id must not be empty".to_string(),
            ));
        }
        for forbidden in ["tier", "trust_level", "low", "medium", "high", "total", "*"] {
            if trimmed.eq_ignore_ascii_case(forbidden)
                || self.reason.trim().eq_ignore_ascii_case(forbidden)
            {
                return Err(AdaptiveCoreError::CoarseTierForbidden);
            }
        }
        if self.min_cpu_floor_pct < ANTI_STARVATION_FLOOR_PCT || self.min_cpu_floor_pct > 100 {
            return Err(AdaptiveCoreError::AntiStarvationViolation);
        }
        let is_essential = matches!(
            trimmed,
            "input"
                | "input_pipeline"
                | "audio"
                | "audio_realtime"
                | "thermal_safety"
                | "trusted_prompt"
                | "adr0007_trusted_prompts"
                | "supervisor"
        );
        if is_essential
            && self
                .forced_sched_class
                .is_some_and(|c| c != WorkloadSchedClass::Interactive)
        {
            return Err(AdaptiveCoreError::ProtectedServiceCannotBeDowngraded);
        }
        Ok(())
    }
}
