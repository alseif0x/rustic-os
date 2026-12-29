// SPDX-License-Identifier: Apache-2.0
//! Deterministic conflict resolution, hysteresis cooldown, device debounce, and
//! exact prior-settings snapshot restoration for Adaptive Core (`#268`).
#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

use super::AdaptiveCoreError;
use super::profiles::{AdaptiveProfile, ProfileKnobs, WorkloadSchedClass};

/// Precedence ranks enforcing strict deterministic conflict resolution:
/// Thermal/LowBattery safety (`100`) > Manual Pin (`80`) > Active Call (`65`)
/// > Pro Audio / Music (`60`) > Fullscreen Gaming (`55`) > App Override (`45`)
/// > Background Builds / Inference (`30`) > Idle Maintenance (`20`) > Balanced (`10`).
pub const RANK_SAFETY: u8 = 100;
pub const RANK_MANUAL_PIN: u8 = 80;
pub const RANK_ACTIVE_CALL: u8 = 65;
pub const RANK_AUDIO_DEVICE: u8 = 60;
pub const RANK_GAMING: u8 = 55;
pub const RANK_APP_OVERRIDE: u8 = 45;
pub const RANK_WORKLOAD: u8 = 30;
pub const RANK_IDLE_MAINTENANCE: u8 = 20;
pub const RANK_BALANCED: u8 = 10;

/// Concrete trigger that nominated a profile candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriggerKind {
    DefaultBaseline,
    ThermalSafety { temp_c: u8, threshold_c: u8 },
    LowBatterySafety { battery_pct: u8, on_ac_power: bool },
    ManualPin { operator_reason: String },
    ActiveCall { call_id: String },
    AudioDeviceConnected { device_id: String, pro_audio: bool },
    GameFullscreen { app_id: String },
    AppOverrideTrigger { app_id: String },
    CompilerBuildActive { job_id: String },
    InferenceWorkloadActive { job_id: String },
    IdleOnAc { idle_duration_ms: u64 },
}

impl TriggerKind {
    /// Returns `true` for safety-critical triggers that bypass dwell cooldown immediately.
    pub const fn is_safety(&self) -> bool {
        matches!(
            self,
            Self::ThermalSafety { .. } | Self::LowBatterySafety { .. }
        )
    }

    /// Returns `true` for explicit operator manual pinning.
    pub const fn is_manual_pin(&self) -> bool {
        matches!(self, Self::ManualPin { .. })
    }
}

/// One competing policy candidate recorded during deterministic conflict resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictCandidate {
    pub profile: AdaptiveProfile,
    pub rank: u8,
    pub trigger: TriggerKind,
    pub selected: bool,
    pub disposition: String,
}

/// Honest power and thermal hardware telemetry snapshot supplied to Adaptive Core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryStatus {
    pub power_telemetry_available: bool,
    pub thermal_telemetry_available: bool,
    pub on_ac_power: Option<bool>,
    pub battery_pct: Option<u8>,
    pub cpu_temp_c: Option<u8>,
    /// Strictly `false` unless verified hardware power measurement telemetry is attached.
    pub physical_power_measured: bool,
}

impl TelemetryStatus {
    /// Telemetry snapshot when verified AC/battery & thermal sensors are attached.
    pub fn verified(
        on_ac_power: bool,
        battery_pct: u8,
        cpu_temp_c: u8,
        physical_power_measured: bool,
    ) -> Self {
        Self {
            power_telemetry_available: true,
            thermal_telemetry_available: true,
            on_ac_power: Some(on_ac_power),
            battery_pct: Some(battery_pct.min(100)),
            cpu_temp_c: Some(cpu_temp_c),
            physical_power_measured,
        }
    }

    /// Honest snapshot when neither hardware power nor thermal telemetry is available.
    pub const fn unavailable() -> Self {
        Self {
            power_telemetry_available: false,
            thermal_telemetry_available: false,
            on_ac_power: None,
            battery_pct: None,
            cpu_temp_c: None,
            physical_power_measured: false,
        }
    }

    /// Generates explicit warnings whenever power or thermal telemetry is unavailable.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.power_telemetry_available {
            out.push(String::from(
                "power telemetry unavailable: low-battery automation disabled; physical_power_measured=false",
            ));
        } else if !self.physical_power_measured {
            out.push(String::from(
                "hardware watt meter unavailable: power telemetry is state-only (physical_power_measured=false)",
            ));
        }
        if !self.thermal_telemetry_available {
            out.push(String::from(
                "thermal telemetry unavailable: thermal safety transitions rely on fallback limits",
            ));
        }
        out
    }
}

/// Kind of workload managed or observed by Adaptive Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkloadKind {
    InputUi,
    TrustedPrompt,
    AudioStream,
    VoiceCall,
    GameSession,
    CompilerBuild,
    LocalInference,
    BackgroundMaintenance,
}

impl WorkloadKind {
    pub const fn is_essential_protected(self) -> bool {
        matches!(
            self,
            Self::InputUi | Self::TrustedPrompt | Self::AudioStream | Self::VoiceCall
        )
    }
}

/// Live workload entry supplied in [`super::SystemSignals`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadJob {
    pub job_id: String,
    pub app_id: String,
    pub kind: WorkloadKind,
    pub essential: bool,
    pub active: bool,
    pub requested_mem_mib: u32,
}

/// Action taken by Adaptive Core for one [`WorkloadJob`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobAction {
    ProtectedEssential,
    PrioritizedInteractive,
    NormalExecution,
    ThrottledWithFloor { cpu_floor_pct: u8, reason: String },
    PausedForHeadroom { reason: String, resumable: bool },
}

/// Per-job decision exposed in [`super::PolicyDecision`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AffectedJobDecision {
    pub job_id: String,
    pub app_id: String,
    pub kind: WorkloadKind,
    pub assigned_class: WorkloadSchedClass,
    pub action: JobAction,
    pub applied_app_override: bool,
    pub anti_starvation_floor_pct: u8,
}

/// Hysteresis and debounce parameters preventing policy flapping (`#268`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HysteresisConfig {
    /// Minimum dwell duration (ms) before an automatic non-safety profile switch takes effect.
    pub min_dwell_ms: u64,
    /// Minimum continuous connection duration (ms) before an audio device triggers `Music`.
    pub device_debounce_ms: u64,
    /// Battery percentage (`<=`) on DC power that latches `LowBattery` safety.
    pub low_battery_enter_pct: u8,
    /// Battery percentage (`>=`) on DC power required to release `LowBattery` latch.
    pub low_battery_exit_pct: u8,
    /// CPU temperature (`>=` C) that latches thermal safety throttling.
    pub thermal_enter_c: u8,
    /// CPU temperature (`<=` C) required to release thermal safety latch.
    pub thermal_exit_c: u8,
    /// Idle duration on AC power before `IdleMaintenance` may activate.
    pub idle_maintenance_min_ms: u64,
}

impl Default for HysteresisConfig {
    fn default() -> Self {
        Self {
            min_dwell_ms: 5_000,
            device_debounce_ms: 1_500,
            low_battery_enter_pct: 20,
            low_battery_exit_pct: 25,
            thermal_enter_c: 88,
            thermal_exit_c: 80,
            idle_maintenance_min_ms: 300_000,
        }
    }
}

impl HysteresisConfig {
    pub fn validate(&self) -> Result<(), AdaptiveCoreError> {
        if self.low_battery_enter_pct > 100
            || self.low_battery_exit_pct > 100
            || self.low_battery_exit_pct < self.low_battery_enter_pct
        {
            return Err(AdaptiveCoreError::InvalidHysteresisConfig);
        }
        if self.thermal_exit_c > self.thermal_enter_c || self.thermal_enter_c == 0 {
            return Err(AdaptiveCoreError::InvalidHysteresisConfig);
        }
        Ok(())
    }
}

/// Captured settings before a transient profile switch, manual pin, or device attach,
/// enabling exact restoration on disconnect, crash, or cancellation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedProfileSnapshot {
    pub profile: AdaptiveProfile,
    pub knobs: ProfileKnobs,
    pub trigger: TriggerKind,
    pub captured_at_ms: u64,
}

/// Outcome of applying hysteresis cooldown & safety latches to a winning candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionOutcome {
    pub active_profile: AdaptiveProfile,
    pub active_knobs: ProfileKnobs,
    pub active_trigger: TriggerKind,
    pub transitioned: bool,
    pub suppressed_flap: bool,
    pub flaps_suppressed_total: u64,
}

/// Stateful hysteresis controller preventing policy flapping across rapid events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HysteresisController {
    config: HysteresisConfig,
    current_profile: AdaptiveProfile,
    current_knobs: ProfileKnobs,
    current_trigger: TriggerKind,
    last_transition_ms: u64,
    has_transitioned: bool,
    transition_count: u64,
    flaps_suppressed: u64,
    thermal_latched: bool,
    low_battery_latched: bool,
}

impl HysteresisController {
    pub fn new(config: HysteresisConfig) -> Result<Self, AdaptiveCoreError> {
        config.validate()?;
        Ok(Self {
            config,
            current_profile: AdaptiveProfile::Balanced,
            current_knobs: ProfileKnobs::for_profile(AdaptiveProfile::Balanced),
            current_trigger: TriggerKind::DefaultBaseline,
            last_transition_ms: 0,
            has_transitioned: false,
            transition_count: 0,
            flaps_suppressed: 0,
            thermal_latched: false,
            low_battery_latched: false,
        })
    }

    pub const fn config(&self) -> HysteresisConfig {
        self.config
    }

    pub const fn current_profile(&self) -> AdaptiveProfile {
        self.current_profile
    }

    pub const fn current_knobs(&self) -> ProfileKnobs {
        self.current_knobs
    }

    pub fn current_trigger(&self) -> &TriggerKind {
        &self.current_trigger
    }

    pub const fn transition_count(&self) -> u64 {
        self.transition_count
    }

    pub const fn flaps_suppressed(&self) -> u64 {
        self.flaps_suppressed
    }

    /// Updates thermal hysteresis latch (`enter >= thermal_enter_c`, `exit <= thermal_exit_c`).
    pub fn update_thermal_latch(&mut self, telemetry: &TelemetryStatus) -> Option<(u8, u8)> {
        if !telemetry.thermal_telemetry_available {
            self.thermal_latched = false;
            return None;
        }
        let temp = telemetry.cpu_temp_c?;
        if temp >= self.config.thermal_enter_c {
            self.thermal_latched = true;
        } else if temp <= self.config.thermal_exit_c {
            self.thermal_latched = false;
        }
        self.thermal_latched
            .then_some((temp, self.config.thermal_enter_c))
    }

    /// Updates low-battery hysteresis latch (`enter <= enter_pct` on DC,
    /// `exit >= exit_pct` or plugged into AC).
    pub fn update_low_battery_latch(&mut self, telemetry: &TelemetryStatus) -> Option<(u8, bool)> {
        if !telemetry.power_telemetry_available {
            self.low_battery_latched = false;
            return None;
        }
        let on_ac = telemetry.on_ac_power?;
        let pct = telemetry.battery_pct?;
        if on_ac {
            self.low_battery_latched = false;
            return None;
        }
        if pct <= self.config.low_battery_enter_pct {
            self.low_battery_latched = true;
        } else if pct >= self.config.low_battery_exit_pct {
            self.low_battery_latched = false;
        }
        self.low_battery_latched.then_some((pct, on_ac))
    }

    /// Captures a restoration snapshot of the currently active profile and knobs.
    pub fn capture_snapshot(&self, now_ms: u64) -> SavedProfileSnapshot {
        SavedProfileSnapshot {
            profile: self.current_profile,
            knobs: self.current_knobs,
            trigger: self.current_trigger.clone(),
            captured_at_ms: now_ms,
        }
    }

    /// Applies hysteresis dwell gating to a winning candidate profile.
    ///
    /// Safety overrides and explicit manual pins bypass dwell cooldown immediately;
    /// automatic non-safety transitions within `min_dwell_ms` of the last transition
    /// are absorbed to prevent policy flapping.
    pub fn apply_candidate(
        &mut self,
        target_profile: AdaptiveProfile,
        trigger: TriggerKind,
        now_ms: u64,
    ) -> TransitionOutcome {
        if target_profile == self.current_profile {
            self.current_trigger = trigger;
            return TransitionOutcome {
                active_profile: self.current_profile,
                active_knobs: self.current_knobs,
                active_trigger: self.current_trigger.clone(),
                transitioned: false,
                suppressed_flap: false,
                flaps_suppressed_total: self.flaps_suppressed,
            };
        }

        let bypass_dwell = trigger.is_safety() || trigger.is_manual_pin();
        let elapsed = now_ms.saturating_sub(self.last_transition_ms);
        if !bypass_dwell && self.has_transitioned && elapsed < self.config.min_dwell_ms {
            self.flaps_suppressed = self.flaps_suppressed.saturating_add(1);
            return TransitionOutcome {
                active_profile: self.current_profile,
                active_knobs: self.current_knobs,
                active_trigger: self.current_trigger.clone(),
                transitioned: false,
                suppressed_flap: true,
                flaps_suppressed_total: self.flaps_suppressed,
            };
        }

        self.current_profile = target_profile;
        self.current_knobs = ProfileKnobs::for_profile(target_profile);
        self.current_trigger = trigger;
        self.last_transition_ms = now_ms;
        self.has_transitioned = true;
        self.transition_count = self.transition_count.saturating_add(1);
        TransitionOutcome {
            active_profile: self.current_profile,
            active_knobs: self.current_knobs,
            active_trigger: self.current_trigger.clone(),
            transitioned: true,
            suppressed_flap: false,
            flaps_suppressed_total: self.flaps_suppressed,
        }
    }

    /// Immediately restores an exact prior [`SavedProfileSnapshot`] on disconnect,
    /// crash, cancellation, or manual unpin.
    pub fn restore_snapshot(&mut self, snapshot: SavedProfileSnapshot, now_ms: u64) {
        if self.current_profile != snapshot.profile {
            self.transition_count = self.transition_count.saturating_add(1);
        }
        self.current_profile = snapshot.profile;
        self.current_knobs = snapshot.knobs;
        self.current_trigger = snapshot.trigger;
        self.last_transition_ms = now_ms;
        self.has_transitioned = true;
    }
}
