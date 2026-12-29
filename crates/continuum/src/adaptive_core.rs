// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Adaptive Core Policy Engine & Workload Harness (`#268`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - Audits [`ControlCapabilityInventory`] BEFORE proposing any kernel change, explicitly
//!   separating supported Ring-0/userspace controls from unavailable hardware controls.
//! - Provides 8 deterministic profiles (`Balanced`, `Music`, `Gaming`, `Builds`, `Inference`,
//!   `Calls`, `LowBattery`, `IdleMaintenance`), per-app overrides, manual pinning, hysteresis
//!   anti-flap cooldown, and exact restoration of prior settings on disconnect/crash/cancel.
//! - Enforces deterministic precedence:
//!   `Thermal/LowBattery Safety > Manual Pin > Active Call/Audio/Gaming > App Override > Builds/Inference > IdleMaintenance > Balanced`.
//! - Unconditionally protects essential services (input, real-time audio, thermal safety,
//!   `ADR-0007` trusted prompts, supervisor) and guarantees `>= 5%` minimum background progress.
#![forbid(unsafe_code)]

pub mod harness;
pub mod hysteresis;
pub mod profiles;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub use harness::{
    BatteryTransitionReport, HarnessComparisonReport, RapidFlapScenarioReport,
    UnavailableTelemetryReport, WorkloadMetrics, run_battery_transition_scenario,
    run_combined_audio_build_inference_benchmark, run_rapid_device_flap_during_call_scenario,
    run_unavailable_telemetry_scenario,
};
pub use hysteresis::{
    AffectedJobDecision, ConflictCandidate, HysteresisConfig, HysteresisController, JobAction,
    RANK_ACTIVE_CALL, RANK_APP_OVERRIDE, RANK_AUDIO_DEVICE, RANK_BALANCED, RANK_GAMING,
    RANK_IDLE_MAINTENANCE, RANK_MANUAL_PIN, RANK_SAFETY, RANK_WORKLOAD, SavedProfileSnapshot,
    TelemetryStatus, TransitionOutcome, TriggerKind, WorkloadJob, WorkloadKind,
};
pub use profiles::{
    ADAPTIVE_CORE_SCHEMA_VERSION, ANTI_STARVATION_FLOOR_PCT, AdaptiveProfile, AppOverride,
    ControlCapability, ControlCapabilityInventory, ControlSupport, ProfileKnobs,
    ProtectedEssentialService, WorkloadSchedClass,
};

/// Fail-closed validation errors returned by Adaptive Core policy configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdaptiveCoreError {
    InvalidProfile(String),
    InvalidOverride(String),
    AntiStarvationViolation,
    ProtectedServiceCannotBeDowngraded,
    CoarseTierForbidden,
    InvalidHysteresisConfig,
    CapabilityInventoryNotAudited,
}

impl AdaptiveCoreError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidProfile(_) => "adaptive_core_invalid_profile",
            Self::InvalidOverride(_) => "adaptive_core_invalid_override",
            Self::AntiStarvationViolation => "adaptive_core_anti_starvation_violation",
            Self::ProtectedServiceCannotBeDowngraded => "adaptive_core_protected_service_downgrade",
            Self::CoarseTierForbidden => "adaptive_core_coarse_tier_forbidden",
            Self::InvalidHysteresisConfig => "adaptive_core_invalid_hysteresis_config",
            Self::CapabilityInventoryNotAudited => "adaptive_core_inventory_not_audited",
        }
    }
}

/// Connected audio interface signal evaluated with device debounce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioDeviceSignal {
    pub device_id: String,
    pub pro_audio: bool,
    pub connected_since_ms: u64,
}

/// Live system signals fed into [`AdaptiveCoreEngine::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSignals {
    pub now_ms: u64,
    pub telemetry: TelemetryStatus,
    /// Current kernel memory pressure level (`0=Normal`, `1=Elevated`, `2=Critical`, `3=Emergency`).
    pub memory_pressure_level: u8,
    pub active_call_id: Option<String>,
    pub connected_audio_devices: Vec<AudioDeviceSignal>,
    pub fullscreen_game_app: Option<String>,
    pub idle_duration_ms: u64,
    /// `true` while an `ADR-0007` compositor Trusted System Prompt is on screen.
    pub trusted_prompt_active: bool,
    pub jobs: Vec<WorkloadJob>,
}

/// Reason prior Adaptive Core settings were restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestorationEvent {
    DeviceDisconnected,
    WorkloadCrashed,
    SessionCancelled,
    ManualUnpin,
}

impl RestorationEvent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceDisconnected => "device_disconnected",
            Self::WorkloadCrashed => "workload_crashed",
            Self::SessionCancelled => "session_cancelled",
            Self::ManualUnpin => "manual_unpin",
        }
    }
}

/// Deterministic report returned whenever prior profile/knob settings are restored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorationReport {
    pub schema_version: String,
    pub event: RestorationEvent,
    pub restored_profile: AdaptiveProfile,
    pub restored_knobs: ProfileKnobs,
    pub active_app_overrides_preserved: usize,
    pub exact_prior_settings_restored: bool,
}

/// Transparent observability snapshot emitted by [`AdaptiveCoreEngine::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub schema_version: String,
    pub evaluated_at_ms: u64,
    pub active_profile: AdaptiveProfile,
    pub knobs: ProfileKnobs,
    pub trigger: TriggerKind,
    pub manual_pin_active: Option<AdaptiveProfile>,
    pub conflict_resolution: Vec<ConflictCandidate>,
    pub hysteresis_suppressed_flap: bool,
    pub flaps_suppressed_total: u64,
    pub affected_jobs: Vec<AffectedJobDecision>,
    pub paused_or_throttled_reasons: Vec<String>,
    pub protected_essential_services: Vec<ProtectedEssentialService>,
    pub min_background_progress_floor_pct: u8,
    pub telemetry_warnings: Vec<String>,
    pub physical_power_measured: bool,
    pub capability_inventory_audited: bool,
}

/// Stateful, pure `#![no_std]` Adaptive Core policy engine (`#268`).
#[derive(Clone, Debug)]
pub struct AdaptiveCoreEngine {
    inventory: ControlCapabilityInventory,
    hysteresis: HysteresisController,
    manual_pin: Option<(AdaptiveProfile, String)>,
    app_overrides: BTreeMap<String, AppOverride>,
    prior_snapshots: Vec<SavedProfileSnapshot>,
}

impl AdaptiveCoreEngine {
    /// Creates a new engine after verifying that `inventory` was audited before kernel changes.
    pub fn new(
        inventory: ControlCapabilityInventory,
        config: HysteresisConfig,
    ) -> Result<Self, AdaptiveCoreError> {
        if !inventory.audited_before_kernel_change {
            return Err(AdaptiveCoreError::CapabilityInventoryNotAudited);
        }
        let hysteresis = HysteresisController::new(config)?;
        Ok(Self {
            inventory,
            hysteresis,
            manual_pin: None,
            app_overrides: BTreeMap::new(),
            prior_snapshots: Vec::new(),
        })
    }

    pub fn inventory(&self) -> &ControlCapabilityInventory {
        &self.inventory
    }

    pub const fn active_profile(&self) -> AdaptiveProfile {
        self.hysteresis.current_profile()
    }

    pub const fn active_knobs(&self) -> ProfileKnobs {
        self.hysteresis.current_knobs()
    }

    pub const fn transition_count(&self) -> u64 {
        self.hysteresis.transition_count()
    }

    pub const fn flaps_suppressed(&self) -> u64 {
        self.hysteresis.flaps_suppressed()
    }

    /// Registers or replaces a validated per-app scheduling/profile override.
    pub fn set_app_override(&mut self, ov: AppOverride) -> Result<(), AdaptiveCoreError> {
        ov.validate()?;
        self.app_overrides.insert(ov.app_id.clone(), ov);
        Ok(())
    }

    /// Removes a previously registered per-app override.
    pub fn remove_app_override(&mut self, app_id: &str) -> Option<AppOverride> {
        self.app_overrides.remove(app_id)
    }

    /// Manually pins `profile`, overriding all automatic device and workload triggers
    /// (thermal and low-battery safety still retain highest precedence).
    pub fn pin_profile(
        &mut self,
        profile: AdaptiveProfile,
        reason: impl Into<String>,
        now_ms: u64,
    ) {
        let reason_str = reason.into();
        if self.manual_pin.is_none() {
            self.prior_snapshots
                .push(self.hysteresis.capture_snapshot(now_ms));
        }
        self.manual_pin = Some((profile, reason_str.clone()));
        let _ = self.hysteresis.apply_candidate(
            profile,
            TriggerKind::ManualPin {
                operator_reason: reason_str,
            },
            now_ms,
        );
    }

    /// Releases an active manual pin and restores the exact prior profile and knobs.
    pub fn unpin_profile(&mut self, now_ms: u64) -> RestorationReport {
        self.manual_pin = None;
        self.restore_on_event(RestorationEvent::ManualUnpin, now_ms)
    }

    /// Restores the exact prior profile and knobs after device disconnect, workload crash,
    /// session cancellation, or manual unpin.
    pub fn restore_on_event(&mut self, event: RestorationEvent, now_ms: u64) -> RestorationReport {
        if matches!(
            event,
            RestorationEvent::SessionCancelled | RestorationEvent::ManualUnpin
        ) {
            self.manual_pin = None;
        }
        let exact_restored = if let Some(snapshot) = self.prior_snapshots.pop() {
            self.hysteresis.restore_snapshot(snapshot, now_ms);
            true
        } else {
            let baseline = SavedProfileSnapshot {
                profile: AdaptiveProfile::Balanced,
                knobs: ProfileKnobs::for_profile(AdaptiveProfile::Balanced),
                trigger: TriggerKind::DefaultBaseline,
                captured_at_ms: now_ms,
            };
            self.hysteresis.restore_snapshot(baseline, now_ms);
            false
        };

        RestorationReport {
            schema_version: ADAPTIVE_CORE_SCHEMA_VERSION.to_string(),
            event,
            restored_profile: self.hysteresis.current_profile(),
            restored_knobs: self.hysteresis.current_knobs(),
            active_app_overrides_preserved: self.app_overrides.len(),
            exact_prior_settings_restored: exact_restored,
        }
    }

    /// Evaluates current signals, resolves conflicts deterministically, applies hysteresis,
    /// classifies every workload with `>= 5%` background floor, and emits full observability.
    pub fn evaluate(&mut self, signals: &SystemSignals) -> PolicyDecision {
        let mut candidates: Vec<(AdaptiveProfile, u8, TriggerKind)> = Vec::new();
        let cfg = self.hysteresis.config();

        // 1. Safety overrides (rank 100): Thermal & Low-Battery safety always dominate.
        if let Some((temp_c, threshold_c)) =
            self.hysteresis.update_thermal_latch(&signals.telemetry)
        {
            candidates.push((
                AdaptiveProfile::LowBattery,
                RANK_SAFETY,
                TriggerKind::ThermalSafety {
                    temp_c,
                    threshold_c,
                },
            ));
        }
        if let Some((battery_pct, on_ac_power)) =
            self.hysteresis.update_low_battery_latch(&signals.telemetry)
        {
            candidates.push((
                AdaptiveProfile::LowBattery,
                RANK_SAFETY,
                TriggerKind::LowBatterySafety {
                    battery_pct,
                    on_ac_power,
                },
            ));
        }

        // 2. Manual pin (rank 80): takes precedence over all automatic device/workload triggers.
        if let Some((pinned, ref reason)) = self.manual_pin {
            candidates.push((
                pinned,
                RANK_MANUAL_PIN,
                TriggerKind::ManualPin {
                    operator_reason: reason.clone(),
                },
            ));
        }

        // 3. Active call / pro audio device (debounced) / fullscreen game.
        if let Some(ref call_id) = signals.active_call_id {
            candidates.push((
                AdaptiveProfile::Calls,
                RANK_ACTIVE_CALL,
                TriggerKind::ActiveCall {
                    call_id: call_id.clone(),
                },
            ));
        }
        for dev in &signals.connected_audio_devices {
            let stable_ms = signals.now_ms.saturating_sub(dev.connected_since_ms);
            if dev.pro_audio && stable_ms >= cfg.device_debounce_ms {
                candidates.push((
                    AdaptiveProfile::Music,
                    RANK_AUDIO_DEVICE,
                    TriggerKind::AudioDeviceConnected {
                        device_id: dev.device_id.clone(),
                        pro_audio: dev.pro_audio,
                    },
                ));
                break;
            }
        }
        if let Some(ref game_app) = signals.fullscreen_game_app {
            candidates.push((
                AdaptiveProfile::Gaming,
                RANK_GAMING,
                TriggerKind::GameFullscreen {
                    app_id: game_app.clone(),
                },
            ));
        }

        // 4. Per-app profile override for currently active apps (rank 45).
        for job in &signals.jobs {
            if job.active
                && let Some(ov) = self.app_overrides.get(&job.app_id)
                && let Some(pref) = ov.preferred_profile
            {
                candidates.push((
                    pref,
                    RANK_APP_OVERRIDE,
                    TriggerKind::AppOverrideTrigger {
                        app_id: job.app_id.clone(),
                    },
                ));
                break;
            }
        }

        // 5. Automatic background workload modes (rank 30).
        if let Some(build) = signals
            .jobs
            .iter()
            .find(|j| j.active && j.kind == WorkloadKind::CompilerBuild)
        {
            candidates.push((
                AdaptiveProfile::Builds,
                RANK_WORKLOAD,
                TriggerKind::CompilerBuildActive {
                    job_id: build.job_id.clone(),
                },
            ));
        }
        if let Some(infer) = signals
            .jobs
            .iter()
            .find(|j| j.active && j.kind == WorkloadKind::LocalInference)
        {
            candidates.push((
                AdaptiveProfile::Inference,
                RANK_WORKLOAD,
                TriggerKind::InferenceWorkloadActive {
                    job_id: infer.job_id.clone(),
                },
            ));
        }

        // 6. Idle maintenance on verified AC power (rank 20).
        if signals.telemetry.on_ac_power == Some(true)
            && signals.idle_duration_ms >= cfg.idle_maintenance_min_ms
            && signals.active_call_id.is_none()
        {
            candidates.push((
                AdaptiveProfile::IdleMaintenance,
                RANK_IDLE_MAINTENANCE,
                TriggerKind::IdleOnAc {
                    idle_duration_ms: signals.idle_duration_ms,
                },
            ));
        }

        // 7. Always include Balanced default fallback (rank 10).
        candidates.push((
            AdaptiveProfile::Balanced,
            RANK_BALANCED,
            TriggerKind::DefaultBaseline,
        ));

        // Deterministic winner: highest rank wins; earlier registration breaks equal-rank ties.
        let mut winner_idx = 0usize;
        for idx in 1..candidates.len() {
            if candidates[idx].1 > candidates[winner_idx].1 {
                winner_idx = idx;
            }
        }
        let (winner_profile, winner_rank, winner_trigger) = candidates[winner_idx].clone();

        // Capture a restoration snapshot only if a real transition into a transient
        // high-priority mode (Calls, Music, Gaming, LowBattery) occurs.
        let pre_snapshot = self.hysteresis.capture_snapshot(signals.now_ms);
        let entering_transient = winner_profile != pre_snapshot.profile
            && matches!(
                winner_profile,
                AdaptiveProfile::Calls
                    | AdaptiveProfile::Music
                    | AdaptiveProfile::Gaming
                    | AdaptiveProfile::LowBattery
            )
            && !matches!(
                pre_snapshot.profile,
                AdaptiveProfile::Calls | AdaptiveProfile::LowBattery
            );

        let outcome =
            self.hysteresis
                .apply_candidate(winner_profile, winner_trigger.clone(), signals.now_ms);
        if outcome.transitioned && entering_transient && self.prior_snapshots.len() < 8 {
            self.prior_snapshots.push(pre_snapshot);
        }

        let conflict_resolution: Vec<ConflictCandidate> = candidates
            .into_iter()
            .enumerate()
            .map(|(idx, (profile, rank, trigger))| {
                let selected = idx == winner_idx;
                let disposition = if selected {
                    if outcome.suppressed_flap {
                        format!(
                            "highest_rank({rank})_held_by_hysteresis_dwell({}ms)",
                            cfg.min_dwell_ms
                        )
                    } else {
                        format!("selected_highest_rank({rank})")
                    }
                } else {
                    format!(
                        "overridden_by_{}(rank_{}>={})",
                        winner_profile.as_str(),
                        winner_rank,
                        rank
                    )
                };
                ConflictCandidate {
                    profile,
                    rank,
                    trigger,
                    selected,
                    disposition,
                }
            })
            .collect();

        let (affected_jobs, paused_or_throttled_reasons) = self.classify_jobs(
            &signals.jobs,
            outcome.active_knobs,
            signals.memory_pressure_level,
            signals.trusted_prompt_active,
        );

        let physical_power_measured = signals.telemetry.power_telemetry_available
            && signals.telemetry.physical_power_measured
            && self.inventory.hardware_power_telemetry_attached;

        PolicyDecision {
            schema_version: ADAPTIVE_CORE_SCHEMA_VERSION.to_string(),
            evaluated_at_ms: signals.now_ms,
            active_profile: outcome.active_profile,
            knobs: outcome.active_knobs,
            trigger: outcome.active_trigger,
            manual_pin_active: self.manual_pin.as_ref().map(|(p, _)| *p),
            conflict_resolution,
            hysteresis_suppressed_flap: outcome.suppressed_flap,
            flaps_suppressed_total: outcome.flaps_suppressed_total,
            affected_jobs,
            paused_or_throttled_reasons,
            protected_essential_services: ProtectedEssentialService::ALL.to_vec(),
            min_background_progress_floor_pct: ANTI_STARVATION_FLOOR_PCT,
            telemetry_warnings: signals.telemetry.warnings(),
            physical_power_measured,
            capability_inventory_audited: self.inventory.audited_before_kernel_change,
        }
    }

    fn classify_jobs(
        &self,
        jobs: &[WorkloadJob],
        knobs: ProfileKnobs,
        memory_pressure_level: u8,
        trusted_prompt_active: bool,
    ) -> (Vec<AffectedJobDecision>, Vec<String>) {
        let mut decisions = Vec::with_capacity(jobs.len());
        let mut reasons = Vec::new();
        let high_mem_pressure = memory_pressure_level >= 2;
        let emergency_mem = memory_pressure_level >= 3;

        for job in jobs {
            let ov = self.app_overrides.get(&job.app_id);

            // Essential services and ADR-0007 trusted prompts are unconditionally protected.
            if job.essential || job.kind.is_essential_protected() {
                decisions.push(AffectedJobDecision {
                    job_id: job.job_id.clone(),
                    app_id: job.app_id.clone(),
                    kind: job.kind,
                    assigned_class: WorkloadSchedClass::Interactive,
                    action: JobAction::ProtectedEssential,
                    applied_app_override: false,
                    anti_starvation_floor_pct: ANTI_STARVATION_FLOOR_PCT,
                });
                continue;
            }

            let floor_pct = ov
                .map_or(ANTI_STARVATION_FLOOR_PCT, |o| o.min_cpu_floor_pct)
                .max(ANTI_STARVATION_FLOOR_PCT);
            let exempt_pause = ov.is_some_and(|o| o.exempt_from_pause) && !emergency_mem;

            let (mut assigned_class, action) = match job.kind {
                WorkloadKind::GameSession => (
                    WorkloadSchedClass::Interactive,
                    JobAction::PrioritizedInteractive,
                ),
                WorkloadKind::LocalInference => {
                    let should_pause = !exempt_pause
                        && (high_mem_pressure
                            || knobs.pause_heavy_inference_on_latency_mode
                            || trusted_prompt_active);
                    if should_pause {
                        let why = if high_mem_pressure {
                            format!(
                                "paused {} ({}): memory pressure level {} requires headroom",
                                job.job_id, job.app_id, memory_pressure_level
                            )
                        } else if trusted_prompt_active {
                            format!(
                                "paused {} ({}): ADR-0007 trusted system prompt active",
                                job.job_id, job.app_id
                            )
                        } else {
                            format!(
                                "paused {} ({}): {} profile protects real-time audio/input latency",
                                job.job_id,
                                job.app_id,
                                knobs.profile.as_str()
                            )
                        };
                        reasons.push(why.clone());
                        (
                            WorkloadSchedClass::Background,
                            JobAction::PausedForHeadroom {
                                reason: why,
                                resumable: true,
                            },
                        )
                    } else if knobs.inference_sched_class == WorkloadSchedClass::Background {
                        let why = format!(
                            "throttled {} ({}) to background (floor {}%, cap {}%) under {} profile",
                            job.job_id,
                            job.app_id,
                            floor_pct,
                            knobs.background_cpu_cap_pct,
                            knobs.profile.as_str()
                        );
                        reasons.push(why.clone());
                        (
                            WorkloadSchedClass::Background,
                            JobAction::ThrottledWithFloor {
                                cpu_floor_pct: floor_pct,
                                reason: why,
                            },
                        )
                    } else {
                        (knobs.inference_sched_class, JobAction::NormalExecution)
                    }
                }
                WorkloadKind::CompilerBuild | WorkloadKind::BackgroundMaintenance => {
                    if job.kind == WorkloadKind::BackgroundMaintenance
                        && !knobs.allow_idle_maintenance
                        && !exempt_pause
                    {
                        let why = format!(
                            "paused {} ({}): idle maintenance deferred during {} profile",
                            job.job_id,
                            job.app_id,
                            knobs.profile.as_str()
                        );
                        reasons.push(why.clone());
                        (
                            WorkloadSchedClass::Background,
                            JobAction::PausedForHeadroom {
                                reason: why,
                                resumable: true,
                            },
                        )
                    } else if knobs.build_sched_class == WorkloadSchedClass::Background
                        || high_mem_pressure
                    {
                        let why = format!(
                            "throttled {} ({}) to background with >= {}% anti-starvation floor under {} profile",
                            job.job_id,
                            job.app_id,
                            floor_pct,
                            knobs.profile.as_str()
                        );
                        reasons.push(why.clone());
                        (
                            WorkloadSchedClass::Background,
                            JobAction::ThrottledWithFloor {
                                cpu_floor_pct: floor_pct,
                                reason: why,
                            },
                        )
                    } else {
                        (knobs.build_sched_class, JobAction::NormalExecution)
                    }
                }
                WorkloadKind::InputUi
                | WorkloadKind::TrustedPrompt
                | WorkloadKind::AudioStream
                | WorkloadKind::VoiceCall => unreachable!("handled by essential guard above"),
            };

            let mut applied_override = false;
            if let Some(ov_ref) = ov
                && let Some(forced) = ov_ref.forced_sched_class
                && !emergency_mem
            {
                assigned_class = forced;
                applied_override = true;
            }

            decisions.push(AffectedJobDecision {
                job_id: job.job_id.clone(),
                app_id: job.app_id.clone(),
                kind: job.kind,
                assigned_class,
                action,
                applied_app_override: applied_override,
                anti_starvation_floor_pct: floor_pct,
            });
        }

        (decisions, reasons)
    }
}
