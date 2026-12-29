// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#279` Declarative Supervision DAG, health state discrimination,
//! monotonic `instance_gen` fencing, bounded exponential backoff + circuit breaker,
//! `ADR-0002` zero revived agent grants, `ADR-0007` 800 ms hardware-only Trusted System Prompt
//! enforcement, and honest device recovery separation.

use rustic_continuum::supervision::{
    DEFAULT_EMERGENCY_DIAGNOSTICS_SERVICE, DeviceResetSupport, FaultKind, HealthState,
    RecoveryOutcome, SUPERVISION_SCHEMA_VERSION, ServiceClass, ServiceDag, ServiceSpec,
    SupervisionError, SupervisorRuntime, TRUSTED_PROMPT_ARMING_DELAY_MS, compute_backoff_ticks,
};
use rustic_crypto::sha256;

#[allow(clippy::too_many_arguments)]
fn make_spec(
    name: &str,
    deps: &[&str],
    class: ServiceClass,
    device_reset: DeviceResetSupport,
    restart_budget_max: u32,
    restart_window_ticks: u64,
    backoff_base_ticks: u64,
    backoff_max_ticks: u64,
    degraded_label: &str,
) -> ServiceSpec {
    ServiceSpec {
        name: name.into(),
        dependencies: deps.iter().map(|s| (*s).into()).collect(),
        owner: "supervisor".into(),
        liveness_probe_interval_ticks: 100,
        liveness_deadline_ticks: 300,
        restart_budget_max,
        restart_window_ticks,
        backoff_base_ticks,
        backoff_max_ticks,
        degraded_mode_label: degraded_label.into(),
        device_reset,
        class,
    }
}

fn build_desktop_dag() -> ServiceDag {
    let specs = vec![
        make_spec(
            DEFAULT_EMERGENCY_DIAGNOSTICS_SERVICE,
            &[],
            ServiceClass::EmergencyDiagnostics,
            DeviceResetSupport::None,
            5,
            10_000,
            10,
            100,
            "emergency diagnostics unavailable",
        ),
        make_spec(
            "rbus-core",
            &[],
            ServiceClass::SystemService,
            DeviceResetSupport::UserSpaceRebind,
            4,
            5_000,
            20,
            200,
            "service bus temporarily rebinding",
        ),
        make_spec(
            "fixture-svc",
            &["rbus-core"],
            ServiceClass::FixtureService,
            DeviceResetSupport::UserSpaceRebind,
            3,
            1_000,
            50,
            200,
            "fixture operations temporarily paused",
        ),
        make_spec(
            "driver-microvm",
            &["rbus-core"],
            ServiceClass::DriverMicroVm,
            DeviceResetSupport::UserSpaceRebind,
            3,
            5_000,
            100,
            800,
            "isolated driver microVM restarting",
        ),
        make_spec(
            "audio-svc",
            &["driver-microvm"],
            ServiceClass::Audio,
            DeviceResetSupport::UserSpaceRebind,
            3,
            5_000,
            40,
            320,
            "audio playback temporarily muted",
        ),
        make_spec(
            "wifi-svc",
            &["rbus-core"],
            ServiceClass::Wifi,
            DeviceResetSupport::PcieFlrSupported,
            3,
            5_000,
            80,
            640,
            "Wi-Fi network temporarily offline during FLR reset",
        ),
        make_spec(
            "gpu-driver",
            &["rbus-core"],
            ServiceClass::GpuDevice,
            DeviceResetSupport::RebootRequired,
            2,
            5_000,
            100,
            500,
            "GPU device faulted; planned reboot required",
        ),
        make_spec(
            "compositor",
            &["rbus-core"],
            ServiceClass::Compositor,
            DeviceResetSupport::UserSpaceRebind,
            3,
            5_000,
            50,
            400,
            "desktop compositor rebinding windows",
        ),
        make_spec(
            "app-session",
            &["compositor"],
            ServiceClass::AppSession,
            DeviceResetSupport::UserSpaceRebind,
            3,
            5_000,
            30,
            240,
            "application session reconnecting",
        ),
        make_spec(
            "agent-worker",
            &["rbus-core"],
            ServiceClass::Agent,
            DeviceResetSupport::None,
            2,
            5_000,
            50,
            400,
            "background agent suspended pending re-authorization",
        ),
        make_spec(
            "editor-store",
            &["rbus-core"],
            ServiceClass::SystemService,
            DeviceResetSupport::UserSpaceRebind,
            3,
            5_000,
            20,
            200,
            "editor local document storage",
        ),
    ];
    ServiceDag::build(specs).expect("desktop supervision DAG builds cleanly")
}

#[test]
fn supervision_dag_orders_dependencies_and_rejects_cycles_and_invalid_specs() {
    let dag = build_desktop_dag();
    let order = dag.startup_order();
    let pos = |name: &str| order.iter().position(|n| n == name).expect("node in order");
    assert!(pos("rbus-core") < pos("driver-microvm"));
    assert!(pos("driver-microvm") < pos("audio-svc"));
    assert!(pos("rbus-core") < pos("compositor"));
    assert!(pos("compositor") < pos("app-session"));

    let shutdown = dag.shutdown_order();
    assert_eq!(shutdown.len(), order.len());
    assert_eq!(shutdown.first(), order.last());
    assert_eq!(shutdown.last(), order.first());
    assert!(dag.depends_on("audio-svc", "rbus-core"));
    assert!(dag.is_unaffected_by(&["editor-store".into()], "audio-svc"));
    assert!(!dag.is_unaffected_by(&["audio-svc".into()], "driver-microvm"));

    let cyclic = vec![
        make_spec(
            "svc-a",
            &["svc-c"],
            ServiceClass::FixtureService,
            DeviceResetSupport::None,
            2,
            1000,
            10,
            100,
            "a",
        ),
        make_spec(
            "svc-b",
            &["svc-a"],
            ServiceClass::FixtureService,
            DeviceResetSupport::None,
            2,
            1000,
            10,
            100,
            "b",
        ),
        make_spec(
            "svc-c",
            &["svc-b"],
            ServiceClass::FixtureService,
            DeviceResetSupport::None,
            2,
            1000,
            10,
            100,
            "c",
        ),
    ];
    assert!(matches!(
        ServiceDag::build(cyclic),
        Err(SupervisionError::CyclicDependency { cycle }) if cycle.len() >= 3
    ));

    let self_dep = vec![make_spec(
        "solo",
        &["solo"],
        ServiceClass::FixtureService,
        DeviceResetSupport::None,
        1,
        100,
        10,
        20,
        "solo",
    )];
    assert_eq!(
        ServiceDag::build(self_dep),
        Err(SupervisionError::SelfDependency {
            service: "solo".into()
        })
    );

    let unknown_dep = vec![make_spec(
        "orphan",
        &["missing"],
        ServiceClass::FixtureService,
        DeviceResetSupport::None,
        1,
        100,
        10,
        20,
        "orphan",
    )];
    assert_eq!(
        ServiceDag::build(unknown_dep),
        Err(SupervisionError::UnknownDependency {
            service: "orphan".into(),
            dependency: "missing".into()
        })
    );

    let mut bad_deadline = make_spec(
        "bad",
        &[],
        ServiceClass::FixtureService,
        DeviceResetSupport::None,
        1,
        100,
        10,
        20,
        "bad",
    );
    bad_deadline.liveness_deadline_ticks = bad_deadline.liveness_probe_interval_ticks;
    assert!(matches!(
        ServiceDag::build(vec![bad_deadline]),
        Err(SupervisionError::InvalidSpec { .. })
    ));
}

#[test]
fn supervision_health_discrimination_and_hung_service_fenced_recovery() {
    let mut sup = SupervisorRuntime::new(build_desktop_dag(), 1_000);
    let binding = sup.bind_client("cli-1", "fixture-svc").expect("bind");
    assert_eq!(binding.bound_instance_gen, 1);
    let _res = sup.register_resource("fixture-svc", "shm-ring-0").unwrap();
    let _io = sup
        .submit_io("fixture-svc", "cli-1", 1, Some("ext-op-pending"))
        .unwrap();

    assert_eq!(
        sup.poll_liveness("fixture-svc", 1_090),
        Ok(HealthState::Healthy)
    );
    assert_eq!(
        sup.poll_liveness("fixture-svc", 1_180),
        Ok(HealthState::Slow)
    );
    assert_eq!(
        sup.recover_hung_service("fixture-svc", 1_180),
        Err(SupervisionError::ServiceNotHung {
            service: "fixture-svc".into(),
            state: HealthState::Slow
        })
    );
    assert_eq!(
        sup.poll_liveness("fixture-svc", 1_300),
        Ok(HealthState::Blocked)
    );

    let edit = sup
        .commit_unaffected_client_edit(
            "editor-1",
            &["editor-store".into()],
            "notes.md",
            b"draft v1",
            1_300,
        )
        .expect("unaffected client edit commits");
    assert_eq!(edit.content_sha256, sha256(b"draft v1"));

    let report = sup
        .recover_hung_service("fixture-svc", 1_300)
        .expect("hang recovery");
    assert_eq!(report.schema_version, SUPERVISION_SCHEMA_VERSION);
    assert_eq!(report.old_instance_gen, 1);
    assert_eq!(report.new_instance_gen, 2);
    assert_eq!(report.revoked_handles, 1);
    assert_eq!(report.cancelled_io_ops, 1);
    assert_eq!(report.released_resources, 1);
    assert_eq!(report.leaked_handles, 0);
    assert_eq!(report.leaked_resources, 0);
    assert_eq!(report.rebound_clients, 1);
    assert_eq!(report.fault_to_usable_ticks, 50);
    assert!(report.emergency_diagnostics_reachable);
    assert!(report.trusted_prompt_bypass_blocked);

    assert_eq!(
        sup.send_fenced_message("fixture-svc", binding.handle_id, 1, None),
        Err(SupervisionError::StaleInstanceGeneration {
            service: "fixture-svc".into(),
            expected: 2,
            received: 1,
        })
    );
    assert_eq!(
        sup.send_fenced_message("fixture-svc", binding.handle_id, 2, None),
        Err(SupervisionError::HandleRevoked {
            service: "fixture-svc".into(),
            handle_id: binding.handle_id,
        })
    );

    let rebound = sup
        .client_binding("cli-1", "fixture-svc")
        .expect("rebound binding")
        .clone();
    assert_eq!(rebound.bound_instance_gen, 2);
    assert_ne!(rebound.handle_id, binding.handle_id);
    sup.send_fenced_message("fixture-svc", rebound.handle_id, 2, Some("ext-op-new"))
        .expect("rebound handle sends cleanly");
}

#[test]
fn supervision_recovers_all_service_domains_enforcing_adr0002_and_adr0007() {
    let mut sup = SupervisorRuntime::new(build_desktop_dag(), 0);

    let b_audio = sup.bind_client("music-app", "audio-svc").unwrap();
    let b_wifi = sup.bind_client("net-mgr", "wifi-svc").unwrap();
    let b_vm = sup.bind_client("drv-client", "driver-microvm").unwrap();
    let b_app = sup.bind_client("shell", "app-session").unwrap();
    let b_agent = sup.bind_client("mission-ctl", "agent-worker").unwrap();
    let b_comp = sup.bind_client("desktop", "compositor").unwrap();

    assert_eq!(
        sup.grant_agent_authority("agent-worker", 1, "/home/docs", "*"),
        Err(SupervisionError::CoarseTierGrantForbidden {
            service: "agent-worker".into()
        })
    );
    sup.grant_agent_authority("agent-worker", 10, "/home/docs/a.md", "fs.read")
        .unwrap();
    sup.grant_agent_authority("agent-worker", 11, "/home/docs/b.md", "fs.write")
        .unwrap();
    assert_eq!(sup.active_agent_grant_count("agent-worker"), Ok(2));

    sup.open_trusted_prompt("compositor", 77, 1_000).unwrap();
    assert!(matches!(
        sup.submit_trusted_prompt_decision(77, 2_000, false),
        Err(SupervisionError::TrustedPromptBypassBlocked { .. })
    ));
    assert!(matches!(
        sup.submit_trusted_prompt_decision(77, 1_000 + TRUSTED_PROMPT_ARMING_DELAY_MS - 1, true),
        Err(SupervisionError::TrustedPromptBypassBlocked { .. })
    ));

    let r_audio = sup.report_crash_and_recover("audio-svc", -11, 200).unwrap();
    assert!(matches!(
        r_audio.outcome,
        RecoveryOutcome::RecoveredUserSpace {
            old_gen: 1,
            new_gen: 2,
            ..
        }
    ));
    assert!(!r_audio.device_reset_performed);
    assert!(!r_audio.flr_invoked);

    let r_vm = sup
        .report_crash_and_recover("driver-microvm", -6, 300)
        .unwrap();
    assert_eq!(r_vm.fault, FaultKind::DriverMicroVmCrash);
    assert_eq!(r_vm.new_instance_gen, 2);

    let r_wifi = sup.report_crash_and_recover("wifi-svc", -9, 400).unwrap();
    assert!(matches!(
        r_wifi.outcome,
        RecoveryOutcome::RecoveredWithPcieFlr {
            old_gen: 1,
            new_gen: 2,
            ..
        }
    ));
    assert!(r_wifi.device_reset_performed);
    assert!(r_wifi.flr_invoked);

    let r_app = sup
        .report_crash_and_recover("app-session", -15, 500)
        .unwrap();
    assert_eq!(r_app.new_instance_gen, 2);

    let r_agent = sup
        .report_crash_and_recover("agent-worker", -9, 600)
        .unwrap();
    assert_eq!(r_agent.revoked_agent_grants, 2);
    assert_eq!(r_agent.revived_grants, 0);
    assert_eq!(sup.active_agent_grant_count("agent-worker"), Ok(0));

    let r_comp = sup
        .report_crash_and_recover("compositor", -11, 700)
        .unwrap();
    assert_eq!(r_comp.new_instance_gen, 2);
    assert!(r_comp.trusted_prompt_bypass_blocked);
    assert!(matches!(
        sup.submit_trusted_prompt_decision(77, 5_000, true),
        Err(SupervisionError::TrustedPromptBypassBlocked { .. })
    ));
    sup.open_trusted_prompt("compositor", 78, 5_000).unwrap();
    assert!(matches!(
        sup.submit_trusted_prompt_decision(78, 5_799, true),
        Err(SupervisionError::TrustedPromptBypassBlocked { .. })
    ));
    assert!(matches!(
        sup.submit_trusted_prompt_decision(78, 5_800, false),
        Err(SupervisionError::TrustedPromptBypassBlocked { .. })
    ));
    sup.submit_trusted_prompt_decision(78, 5_800, true)
        .expect("hardware input after >= 800 ms succeeds on fresh prompt");

    for (svc, handle) in [
        ("audio-svc", b_audio.handle_id),
        ("wifi-svc", b_wifi.handle_id),
        ("driver-microvm", b_vm.handle_id),
        ("app-session", b_app.handle_id),
        ("agent-worker", b_agent.handle_id),
        ("compositor", b_comp.handle_id),
    ] {
        assert_eq!(
            sup.send_fenced_message(svc, handle, 1, None),
            Err(SupervisionError::StaleInstanceGeneration {
                service: svc.into(),
                expected: 2,
                received: 1,
            })
        );
    }

    sup.commit_unaffected_client_edit(
        "writer-app",
        &["editor-store".into()],
        "chapter1.md",
        b"uninterrupted prose",
        750,
    )
    .unwrap();
    let telemetry = sup.telemetry_report();
    assert_eq!(telemetry.schema_version, SUPERVISION_SCHEMA_VERSION);
    assert_eq!(telemetry.leaked_handles, 0);
    assert_eq!(telemetry.leaked_resources, 0);
    assert_eq!(telemetry.revived_grants, 0);
    assert_eq!(telemetry.duplicate_external_ops, 0);
    assert_eq!(telemetry.unaffected_client_edits_committed, 1);
    assert!(telemetry.emergency_diagnostics_reachable);
    assert!(telemetry.trusted_prompt_bypass_blocked);
    assert!(!telemetry.user_status_transitions.is_empty());
}

#[test]
fn supervision_exponential_backoff_circuit_breaker_prevents_restart_storm() {
    assert_eq!(compute_backoff_ticks(50, 200, 0), 50);
    assert_eq!(compute_backoff_ticks(50, 200, 1), 100);
    assert_eq!(compute_backoff_ticks(50, 200, 2), 200);
    assert_eq!(compute_backoff_ticks(50, 200, 3), 200);
    assert_eq!(compute_backoff_ticks(50, 200, 64), 200);

    let mut sup = SupervisorRuntime::new(build_desktop_dag(), 0);
    let b = sup.bind_client("cli", "fixture-svc").unwrap();
    let io_id = sup
        .submit_io("fixture-svc", "cli", b.bound_instance_gen, Some("op-pay-1"))
        .unwrap();
    sup.complete_external_op("fixture-svc", io_id).unwrap();

    let r1 = sup
        .report_crash_and_recover("fixture-svc", -11, 100)
        .unwrap();
    assert_eq!(
        r1.outcome,
        RecoveryOutcome::RecoveredUserSpace {
            old_gen: 1,
            new_gen: 2,
            backoff_ticks: 50,
        }
    );
    let r2 = sup
        .report_crash_and_recover("fixture-svc", -11, 200)
        .unwrap();
    assert_eq!(
        r2.outcome,
        RecoveryOutcome::RecoveredUserSpace {
            old_gen: 2,
            new_gen: 3,
            backoff_ticks: 100,
        }
    );
    let r3 = sup
        .report_crash_and_recover("fixture-svc", -11, 350)
        .unwrap();
    assert_eq!(
        r3.outcome,
        RecoveryOutcome::RecoveredUserSpace {
            old_gen: 3,
            new_gen: 4,
            backoff_ticks: 200,
        }
    );

    let b4 = sup.client_binding("cli", "fixture-svc").unwrap().clone();
    assert_eq!(
        sup.send_fenced_message("fixture-svc", b4.handle_id, 4, Some("op-pay-1")),
        Err(SupervisionError::DuplicateExternalOperation {
            service: "fixture-svc".into(),
            operation_id: "op-pay-1".into(),
        })
    );

    let r4 = sup
        .report_crash_and_recover("fixture-svc", -11, 600)
        .unwrap();
    assert_eq!(
        r4.outcome,
        RecoveryOutcome::CircuitBreakerOpened {
            blocked_attempts: 1
        }
    );
    assert!(r4.restart_storm_prevented);
    assert!(r4.emergency_diagnostics_reachable);
    assert_eq!(
        sup.service_health("fixture-svc"),
        Ok(HealthState::CircuitOpen)
    );
    assert_eq!(sup.service_instance_gen("fixture-svc"), Ok(4));

    for tick in [650, 700, 750] {
        let blocked = sup
            .report_crash_and_recover("fixture-svc", -11, tick)
            .unwrap();
        assert!(matches!(
            blocked.outcome,
            RecoveryOutcome::CircuitBreakerOpened { .. }
        ));
        assert!(!blocked.user_space_restart_attempted);
        assert_eq!(sup.service_instance_gen("fixture-svc"), Ok(4));
    }

    assert!(sup.emergency_diagnostics_reachable());
    sup.commit_unaffected_client_edit(
        "editor-2",
        &["editor-store".into()],
        "safe.txt",
        b"saved during breaker trip",
        800,
    )
    .unwrap();
    let telemetry = sup.telemetry_report();
    assert!(telemetry.restart_storm_prevented);
    assert!(telemetry.emergency_diagnostics_reachable);
    assert_eq!(telemetry.leaked_handles, 0);
    assert_eq!(telemetry.leaked_resources, 0);
    assert_eq!(telemetry.revived_grants, 0);
    assert_eq!(telemetry.duplicate_external_ops, 0);

    sup.operator_reset_circuit("fixture-svc", 900).unwrap();
    assert_eq!(sup.service_health("fixture-svc"), Ok(HealthState::Healthy));
    assert_eq!(sup.service_instance_gen("fixture-svc"), Ok(5));
}

#[test]
fn supervision_honestly_escalates_devices_without_hardware_reset_support() {
    let mut sup = SupervisorRuntime::new(build_desktop_dag(), 0);
    sup.bind_client("ui", "gpu-driver").unwrap();
    sup.register_resource("gpu-driver", "gpu-bar0").unwrap();

    let gpu_rep = sup
        .report_device_fault_and_recover("gpu-driver", "GPU ring hang", 500)
        .unwrap();
    assert!(matches!(
        gpu_rep.outcome,
        RecoveryOutcome::EscalatedRebootRequired { .. }
    ));
    assert!(!gpu_rep.user_space_restart_attempted);
    assert!(!gpu_rep.device_reset_performed);
    assert!(!gpu_rep.flr_invoked);
    assert!(gpu_rep.reboot_required);
    assert_eq!(gpu_rep.leaked_handles, 0);
    assert_eq!(gpu_rep.leaked_resources, 0);
    assert_eq!(
        sup.service_health("gpu-driver"),
        Ok(HealthState::RebootRequired)
    );
    assert_eq!(sup.service_instance_gen("gpu-driver"), Ok(1));

    sup.set_hardware_flr_capable("wifi-svc", false).unwrap();
    let wifi_rep = sup
        .report_device_fault_and_recover("wifi-svc", "DMA stall", 600)
        .unwrap();
    assert!(matches!(
        wifi_rep.outcome,
        RecoveryOutcome::EscalatedRebootRequired { .. }
    ));
    assert!(wifi_rep.reboot_required);
    assert!(!wifi_rep.flr_invoked);
    assert_eq!(
        sup.service_health("wifi-svc"),
        Ok(HealthState::RebootRequired)
    );
    assert!(sup.emergency_diagnostics_reachable());
}
