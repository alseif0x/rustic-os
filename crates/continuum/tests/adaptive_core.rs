// SPDX-License-Identifier: Apache-2.0
//! Comprehensive acceptance tests for Wave 4 / M131 `#268` Adaptive Core Policy Engine
//! and repeatable synthetic workload harness.
#![forbid(unsafe_code)]

use rustic_continuum::adaptive_core::{
    ADAPTIVE_CORE_SCHEMA_VERSION, ANTI_STARVATION_FLOOR_PCT, AdaptiveCoreEngine, AdaptiveCoreError,
    AdaptiveProfile, AppOverride, AudioDeviceSignal, ControlCapabilityInventory, ControlSupport,
    HysteresisConfig, JobAction, ProfileKnobs, ProtectedEssentialService, RANK_ACTIVE_CALL,
    RANK_MANUAL_PIN, RANK_SAFETY, RestorationEvent, SystemSignals, TelemetryStatus, TriggerKind,
    WorkloadJob, WorkloadKind, WorkloadSchedClass, run_battery_transition_scenario,
    run_combined_audio_build_inference_benchmark, run_rapid_device_flap_during_call_scenario,
    run_unavailable_telemetry_scenario,
};

fn base_signals(now_ms: u64, telemetry: TelemetryStatus) -> SystemSignals {
    SystemSignals {
        now_ms,
        telemetry,
        memory_pressure_level: 0,
        active_call_id: None,
        connected_audio_devices: Vec::new(),
        fullscreen_game_app: None,
        idle_duration_ms: 0,
        trusted_prompt_active: false,
        jobs: Vec::new(),
    }
}

#[test]
fn capability_inventory_audits_supported_and_unsupported_controls_before_kernel_changes() {
    let inv = ControlCapabilityInventory::rusticos_v7_default(false, false);
    assert_eq!(inv.schema_version, ADAPTIVE_CORE_SCHEMA_VERSION);
    assert!(inv.audited_before_kernel_change);
    assert!(inv.entries.iter().all(|e| !e.proposes_kernel_change));

    // Existing Ring-0 + userspace controls are honestly marked Supported.
    for id in [
        "cpu.sched_class",
        "mem.stats_and_pressure",
        "mem.emergency_reserve",
        "audio.buffer_quantum",
        "jobs.cooperative_pause_throttle",
    ] {
        assert!(inv.is_supported(id), "expected {id} to be supported");
    }

    // Absent hardware/driver controls are honestly marked Unsupported (never fabricated).
    for id in [
        "power.hardware_watt_telemetry",
        "thermal.hardware_die_sensor",
        "gpu.vram_hard_cap",
        "io.nvme_per_process_iops_cgroup",
    ] {
        assert_eq!(
            inv.support_for(id),
            Some(ControlSupport::Unsupported),
            "{id}"
        );
    }
    assert_eq!(
        inv.support_for("net.per_process_traffic_shaper"),
        Some(ControlSupport::PartialSimulated)
    );
    assert!(inv.supported_controls().len() >= 5);
    assert!(inv.unsupported_controls().len() >= 4);

    // Unaudited inventory must fail closed on engine construction.
    let mut unaudited = inv.clone();
    unaudited.audited_before_kernel_change = false;
    assert_eq!(
        AdaptiveCoreEngine::new(unaudited, HysteresisConfig::default()).unwrap_err(),
        AdaptiveCoreError::CapabilityInventoryNotAudited
    );

    // Invalid hysteresis bands fail closed too.
    let bad_hyst = HysteresisConfig {
        low_battery_enter_pct: 30,
        low_battery_exit_pct: 20,
        ..HysteresisConfig::default()
    };
    assert_eq!(
        AdaptiveCoreEngine::new(inv, bad_hyst).unwrap_err(),
        AdaptiveCoreError::InvalidHysteresisConfig
    );
}

#[test]
fn all_eight_profiles_validate_and_enforce_anti_starvation_and_essential_protection() {
    assert_eq!(AdaptiveProfile::ALL.len(), 8);
    for profile in AdaptiveProfile::ALL {
        assert_eq!(AdaptiveProfile::from_name(profile.as_str()), Some(profile));
        let knobs = ProfileKnobs::for_profile(profile);
        assert_eq!(knobs.profile, profile);
        assert!(knobs.validate().is_ok());
        assert!(knobs.background_cpu_cap_pct >= ANTI_STARVATION_FLOOR_PCT);
        assert_eq!(knobs.audio_sched_class, WorkloadSchedClass::Interactive);
        assert_eq!(knobs.input_sched_class, WorkloadSchedClass::Interactive);
    }
    assert_eq!(AdaptiveProfile::from_name("unknown_profile"), None);

    // Reject lowering background floor below 5%.
    let mut bad_floor = ProfileKnobs::for_profile(AdaptiveProfile::Music);
    bad_floor.background_cpu_cap_pct = 4;
    assert_eq!(
        bad_floor.validate(),
        Err(AdaptiveCoreError::AntiStarvationViolation)
    );

    // Reject downgrading audio or input scheduling class.
    let mut bad_audio = ProfileKnobs::for_profile(AdaptiveProfile::Balanced);
    bad_audio.audio_sched_class = WorkloadSchedClass::Background;
    assert_eq!(
        bad_audio.validate(),
        Err(AdaptiveCoreError::ProtectedServiceCannotBeDowngraded)
    );
}

#[test]
fn deterministic_conflict_resolution_safety_over_manual_pin_over_call_audio_workloads() {
    let inv = ControlCapabilityInventory::rusticos_v7_default(true, true);
    let mut engine = AdaptiveCoreEngine::new(inv, HysteresisConfig::default()).unwrap();

    // Active Call beats Pro Audio device + Game + Builds + Inference deterministically.
    let mut sig = base_signals(10_000, TelemetryStatus::verified(true, 95, 55, true));
    sig.active_call_id = Some("call-42".to_string());
    sig.connected_audio_devices.push(AudioDeviceSignal {
        device_id: "usb-interface".to_string(),
        pro_audio: true,
        connected_since_ms: 1_000,
    });
    sig.fullscreen_game_app = Some("space.game".to_string());
    sig.jobs.push(WorkloadJob {
        job_id: "build-7".to_string(),
        app_id: "cargo.rustc".to_string(),
        kind: WorkloadKind::CompilerBuild,
        essential: false,
        active: true,
        requested_mem_mib: 64,
    });
    let d_call = engine.evaluate(&sig);
    assert_eq!(d_call.active_profile, AdaptiveProfile::Calls);
    assert!(matches!(d_call.trigger, TriggerKind::ActiveCall { .. }));
    assert!(d_call.conflict_resolution.iter().any(|c| {
        c.selected && c.rank == RANK_ACTIVE_CALL && c.profile == AdaptiveProfile::Calls
    }));
    assert!(d_call.conflict_resolution.iter().any(|c| {
        !c.selected
            && c.profile == AdaptiveProfile::Music
            && c.disposition.contains("overridden_by_calls")
    }));

    // Manual Pin overrides automatic Call + Audio + Game triggers!
    engine.pin_profile(AdaptiveProfile::Builds, "urgent release build", 12_000);
    sig.now_ms = 12_500;
    let d_pin = engine.evaluate(&sig);
    assert_eq!(d_pin.active_profile, AdaptiveProfile::Builds);
    assert_eq!(d_pin.manual_pin_active, Some(AdaptiveProfile::Builds));
    assert!(d_pin.conflict_resolution.iter().any(|c| {
        c.selected && c.rank == RANK_MANUAL_PIN && c.profile == AdaptiveProfile::Builds
    }));

    // Thermal safety (90 C >= 88 C) overrides even Manual Pin immediately!
    sig.now_ms = 13_000;
    sig.telemetry = TelemetryStatus::verified(true, 95, 90, true);
    let d_thermal = engine.evaluate(&sig);
    assert_eq!(d_thermal.active_profile, AdaptiveProfile::LowBattery);
    assert!(matches!(
        d_thermal.trigger,
        TriggerKind::ThermalSafety { temp_c: 90, .. }
    ));
    assert!(
        d_thermal
            .conflict_resolution
            .iter()
            .any(|c| { c.selected && c.rank == RANK_SAFETY })
    );

    // Once thermal cools below exit hysteresis (<= 80 C), Manual Pin resumes cleanly.
    sig.now_ms = 14_000;
    sig.telemetry = TelemetryStatus::verified(true, 95, 78, true);
    let d_cooled = engine.evaluate(&sig);
    assert_eq!(d_cooled.active_profile, AdaptiveProfile::Builds);

    // Low battery safety (15% on DC) ALSO overrides Manual Pin immediately!
    sig.now_ms = 15_000;
    sig.telemetry = TelemetryStatus::verified(false, 15, 60, true);
    let d_low_bat = engine.evaluate(&sig);
    assert_eq!(d_low_bat.active_profile, AdaptiveProfile::LowBattery);
    assert!(matches!(
        d_low_bat.trigger,
        TriggerKind::LowBatterySafety {
            battery_pct: 15,
            ..
        }
    ));
}

#[test]
fn per_app_overrides_enforce_validation_and_protect_essential_services_and_adr0007() {
    let inv = ControlCapabilityInventory::rusticos_v7_default(false, false);
    let mut engine = AdaptiveCoreEngine::new(inv, HysteresisConfig::default()).unwrap();

    // Reject ADR-0002 coarse tier strings.
    assert_eq!(
        engine.set_app_override(AppOverride {
            app_id: "high".to_string(),
            forced_sched_class: Some(WorkloadSchedClass::Interactive),
            min_cpu_floor_pct: 10,
            preferred_profile: None,
            exempt_from_pause: false,
            reason: "bad".to_string(),
        }),
        Err(AdaptiveCoreError::CoarseTierForbidden)
    );

    // Reject floor below 5%.
    assert_eq!(
        engine.set_app_override(AppOverride {
            app_id: "cargo.rustc".to_string(),
            forced_sched_class: Some(WorkloadSchedClass::Background),
            min_cpu_floor_pct: 2,
            preferred_profile: None,
            exempt_from_pause: false,
            reason: "starve".to_string(),
        }),
        Err(AdaptiveCoreError::AntiStarvationViolation)
    );

    // Reject attempting to downgrade essential service or ADR-0007 trusted prompts.
    assert_eq!(
        engine.set_app_override(AppOverride {
            app_id: "adr0007_trusted_prompts".to_string(),
            forced_sched_class: Some(WorkloadSchedClass::Background),
            min_cpu_floor_pct: 10,
            preferred_profile: None,
            exempt_from_pause: false,
            reason: "demote".to_string(),
        }),
        Err(AdaptiveCoreError::ProtectedServiceCannotBeDowngraded)
    );

    // Register valid per-app override for compiler.
    engine
        .set_app_override(AppOverride {
            app_id: "cargo.rustc".to_string(),
            forced_sched_class: Some(WorkloadSchedClass::Normal),
            min_cpu_floor_pct: 15,
            preferred_profile: Some(AdaptiveProfile::Builds),
            exempt_from_pause: true,
            reason: "developer interactive compile priority".to_string(),
        })
        .unwrap();

    // Evaluate with active ADR-0007 trusted prompt + inference + compiler + audio + input.
    let mut sig = base_signals(8_000, TelemetryStatus::unavailable());
    sig.trusted_prompt_active = true;
    sig.jobs = vec![
        WorkloadJob {
            job_id: "j-in".to_string(),
            app_id: "input_pipeline".to_string(),
            kind: WorkloadKind::InputUi,
            essential: true,
            active: true,
            requested_mem_mib: 8,
        },
        WorkloadJob {
            job_id: "j-prompt".to_string(),
            app_id: "adr0007_trusted_prompts".to_string(),
            kind: WorkloadKind::TrustedPrompt,
            essential: true,
            active: true,
            requested_mem_mib: 4,
        },
        WorkloadJob {
            job_id: "j-audio".to_string(),
            app_id: "audio_realtime".to_string(),
            kind: WorkloadKind::AudioStream,
            essential: true,
            active: true,
            requested_mem_mib: 16,
        },
        WorkloadJob {
            job_id: "j-build".to_string(),
            app_id: "cargo.rustc".to_string(),
            kind: WorkloadKind::CompilerBuild,
            essential: false,
            active: true,
            requested_mem_mib: 64,
        },
        WorkloadJob {
            job_id: "j-infer".to_string(),
            app_id: "local.llm".to_string(),
            kind: WorkloadKind::LocalInference,
            essential: false,
            active: true,
            requested_mem_mib: 128,
        },
    ];
    let decision = engine.evaluate(&sig);

    assert_eq!(decision.active_profile, AdaptiveProfile::Builds);
    assert_eq!(
        decision.protected_essential_services,
        ProtectedEssentialService::ALL.to_vec()
    );
    assert_eq!(
        decision.min_background_progress_floor_pct,
        ANTI_STARVATION_FLOOR_PCT
    );
    assert!(decision.capability_inventory_audited);

    // Essential jobs are unconditionally Interactive + ProtectedEssential.
    for essential_id in ["j-in", "j-prompt", "j-audio"] {
        let j = decision
            .affected_jobs
            .iter()
            .find(|x| x.job_id == essential_id)
            .unwrap();
        assert_eq!(j.assigned_class, WorkloadSchedClass::Interactive);
        assert_eq!(j.action, JobAction::ProtectedEssential);
    }

    // Compiler override applied cleanly.
    let build = decision
        .affected_jobs
        .iter()
        .find(|x| x.job_id == "j-build")
        .unwrap();
    assert!(build.applied_app_override);
    assert_eq!(build.assigned_class, WorkloadSchedClass::Normal);
    assert_eq!(build.anti_starvation_floor_pct, 15);

    // Local inference paused transparently while ADR-0007 trusted prompt is active.
    let infer = decision
        .affected_jobs
        .iter()
        .find(|x| x.job_id == "j-infer")
        .unwrap();
    assert!(matches!(
        infer.action,
        JobAction::PausedForHeadroom {
            resumable: true,
            ..
        }
    ));
    assert!(
        decision
            .paused_or_throttled_reasons
            .iter()
            .any(|r| r.contains("ADR-0007"))
    );
}

#[test]
fn hysteresis_debounce_and_exact_restoration_on_disconnect_crash_cancel_and_unpin() {
    let inv = ControlCapabilityInventory::rusticos_v7_default(false, false);
    let mut engine = AdaptiveCoreEngine::new(inv, HysteresisConfig::default()).unwrap();

    // Enter Builds baseline first.
    let mut sig = base_signals(1_000, TelemetryStatus::unavailable());
    sig.jobs.push(WorkloadJob {
        job_id: "b-1".to_string(),
        app_id: "cargo.rustc".to_string(),
        kind: WorkloadKind::CompilerBuild,
        essential: false,
        active: true,
        requested_mem_mib: 64,
    });
    assert_eq!(
        engine.evaluate(&sig).active_profile,
        AdaptiveProfile::Builds
    );
    let builds_knobs = engine.active_knobs();

    // Audio device connected for only 400 ms (< 1500 ms debounce) must NOT trigger Music.
    sig.now_ms = 8_000;
    sig.connected_audio_devices.push(AudioDeviceSignal {
        device_id: "usb-dac".to_string(),
        pro_audio: true,
        connected_since_ms: 7_600,
    });
    assert_eq!(
        engine.evaluate(&sig).active_profile,
        AdaptiveProfile::Builds
    );

    // Once stable >= 1500 ms (at 9500 ms), Music activates and captures exact Builds snapshot.
    sig.now_ms = 9_500;
    assert_eq!(engine.evaluate(&sig).active_profile, AdaptiveProfile::Music);

    // Rapid switch back to Builds 500 ms later (< 5000 ms dwell) is suppressed as a flap.
    sig.now_ms = 10_000;
    sig.connected_audio_devices.clear();
    let suppressed = engine.evaluate(&sig);
    assert_eq!(suppressed.active_profile, AdaptiveProfile::Music);
    assert!(suppressed.hysteresis_suppressed_flap);
    assert_eq!(suppressed.flaps_suppressed_total, 1);

    // Device disconnect restores exact Builds profile + knobs.
    let r_disc = engine.restore_on_event(RestorationEvent::DeviceDisconnected, 10_200);
    assert!(r_disc.exact_prior_settings_restored);
    assert_eq!(r_disc.restored_profile, AdaptiveProfile::Builds);
    assert_eq!(r_disc.restored_knobs, builds_knobs);

    // Enter Gaming, then simulate workload crash -> restores exact Builds settings.
    sig.now_ms = 20_000;
    sig.fullscreen_game_app = Some("sim.game".to_string());
    assert_eq!(
        engine.evaluate(&sig).active_profile,
        AdaptiveProfile::Gaming
    );
    let r_crash = engine.restore_on_event(RestorationEvent::WorkloadCrashed, 20_500);
    assert!(r_crash.exact_prior_settings_restored);
    assert_eq!(r_crash.restored_profile, AdaptiveProfile::Builds);
    assert_eq!(r_crash.restored_knobs, builds_knobs);

    // Pin to Inference, then cancel session -> restores exact Builds settings and clears pin.
    engine.pin_profile(AdaptiveProfile::Inference, "batch test", 25_000);
    assert_eq!(engine.active_profile(), AdaptiveProfile::Inference);
    let r_cancel = engine.restore_on_event(RestorationEvent::SessionCancelled, 25_500);
    assert!(r_cancel.exact_prior_settings_restored);
    assert_eq!(r_cancel.restored_profile, AdaptiveProfile::Builds);
    assert_eq!(r_cancel.restored_knobs, builds_knobs);

    // Pin to Music, then unpin -> restores exact Builds settings.
    engine.pin_profile(AdaptiveProfile::Music, "live recording", 30_000);
    assert_eq!(engine.active_profile(), AdaptiveProfile::Music);
    let r_unpin = engine.unpin_profile(30_500);
    assert!(r_unpin.exact_prior_settings_restored);
    assert_eq!(r_unpin.restored_profile, AdaptiveProfile::Builds);
    assert_eq!(r_unpin.restored_knobs, builds_knobs);
}

#[test]
fn repeatable_workload_harness_beats_baseline_and_covers_flap_battery_and_missing_telemetry() {
    // 1. Combined audio + build + inference benchmark is deterministic and beats baseline.
    let run_a = run_combined_audio_build_inference_benchmark(TelemetryStatus::unavailable());
    let run_b = run_combined_audio_build_inference_benchmark(TelemetryStatus::unavailable());
    assert_eq!(run_a, run_b, "benchmark must be 100% repeatable");
    assert_eq!(run_a.schema_version, ADAPTIVE_CORE_SCHEMA_VERSION);
    assert!(run_a.audio_underruns_reduced);
    assert_eq!(run_a.adaptive.audio_underruns, 0);
    assert!(run_a.baseline.audio_underruns > 0);
    assert!(run_a.p95_input_delay_improved);
    assert!(run_a.adaptive.p95_input_delay_ms < run_a.baseline.p95_input_delay_ms);
    assert!(run_a.memory_pressure_bounded);
    assert!(run_a.background_anti_starvation_preserved);
    assert!(run_a.adaptive.background_quanta_share_pct >= ANTI_STARVATION_FLOOR_PCT);
    assert!(run_a.adaptive.build_units_completed > 0);
    assert!(!run_a.physical_power_measured);
    assert!(run_a.simulated_result);

    // 2. Rapid USB audio device connect/disconnect during active voice call.
    let flap = run_rapid_device_flap_during_call_scenario();
    assert_eq!(flap.schema_version, ADAPTIVE_CORE_SCHEMA_VERSION);
    assert_eq!(flap.device_toggle_events, 8);
    assert_eq!(flap.profile_switches_during_call, 0);
    assert!(flap.call_remained_protected);
    assert!(flap.flaps_suppressed >= 1);
    assert_eq!(
        flap.restored_profile_after_disconnect,
        AdaptiveProfile::Builds
    );
    assert!(flap.exact_prior_settings_restored);
    assert!(flap.simulated_result);

    // 3. AC -> DC -> LowBattery -> hysteresis hold -> recovery -> AC.
    let bat = run_battery_transition_scenario(false);
    assert_eq!(bat.schema_version, ADAPTIVE_CORE_SCHEMA_VERSION);
    assert!(bat.entered_low_battery);
    assert!(bat.held_through_hysteresis_band);
    assert!(bat.exited_after_recovery_or_ac);
    assert!(!bat.physical_power_measured);
    assert!(bat.simulated_result);

    // 4. Unavailable power + thermal telemetry reports honest warnings without fabricating data.
    let missing = run_unavailable_telemetry_scenario();
    assert_eq!(missing.schema_version, ADAPTIVE_CORE_SCHEMA_VERSION);
    assert_eq!(missing.active_profile, AdaptiveProfile::Balanced);
    assert!(missing.warning_count >= 2);
    assert!(missing.unsupported_controls_reported >= 4);
    assert!(!missing.physical_power_measured);
    assert!(missing.simulated_result);
}
