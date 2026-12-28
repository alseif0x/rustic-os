// SPDX-License-Identifier: Apache-2.0
//! Integration tests covering all `#352` (Persistent Intent) and `#312`
//! (Predicate-Verified Continuation) acceptance scenarios.

use rustic_agent::{
    AttemptState, FileChangeCheck, INTENT_SCHEMA_VERSION, IncomingEvent, IntentError, IntentLimits,
    IntentState, IntentStore, NewIntentParams, NewProofReceiptParams, NewWaitCheckpointParams,
    ReceiptLedger, ResumePolicy, VerificationMethod, WaitEventKind, WaitPredicate,
    parse_intent_store, recover_store_from_text, serialize_intent_store, verify_file_change,
};

fn base_intent_params(owner: &str, objective: &str, scope: &str, tick: u64) -> NewIntentParams {
    NewIntentParams {
        owner: String::from(owner),
        objective: String::from(objective),
        scope_references: vec![String::from(scope)],
        limits: IntentLimits {
            time_limit_ms: 3_600_000,
            spend_ceiling_minor: 1_000,
            spent_minor: 0,
            retry_limit: 3,
        },
        success_checks: vec![String::from("verified receipt recorded")],
        idempotency_key: None,
        now_tick: tick,
    }
}

fn record_verified_file_receipt(
    ledger: &mut ReceiptLedger,
    op_id: &str,
    mission_id: Option<u64>,
    target: &str,
    rev_before: &str,
    rev_after: &str,
    tick: u64,
) -> u64 {
    let rec = ledger
        .create_receipt(NewProofReceiptParams {
            operation_id: String::from(op_id),
            mission_id,
            step_id: String::from("apply-change"),
            attempt: 1,
            actor: String::from("worker"),
            authorized_target: String::from(target),
            input_revision: String::from(rev_before),
            expected_effect: String::from("file updated"),
            verification_method: VerificationMethod::FileChange,
            started_tick: tick,
        })
        .expect("create receipt");
    let state = verify_file_change(
        rec,
        &FileChangeCheck {
            service_name: String::from("vfs"),
            expected_revision: String::from(rev_after),
            observed_revision: Some(String::from(rev_after)),
            request_accepted: true,
            detail: String::from("revision matched"),
        },
        tick + 1,
    );
    assert_eq!(state, rustic_agent::ReceiptState::Verified);
    rec.receipt_id
}

#[test]
fn issue_352_scenario_1_multi_mission_handoff_and_offline_manual_workflow() {
    let mut store = IntentStore::new();
    let mut ledger = ReceiptLedger::new();

    // Create persistent goal with idempotency deduplication.
    let mut params = base_intent_params(
        "alice",
        "Ship v2 parser across two missions",
        "/work/app",
        10,
    );
    params.idempotency_key = Some(42);
    let first = store.create_intent(params.clone()).expect("create intent");
    assert!(!first.deduplicated);
    assert_eq!(first.intent.schema_version, INTENT_SCHEMA_VERSION);
    assert_eq!(first.intent.state, IntentState::Planned);

    let dup = store.create_intent(params).expect("dedup create");
    assert!(dup.deduplicated);
    assert_eq!(dup.intent.id, first.intent.id);
    assert_eq!(store.all().len(), 1);

    let intent_id = first.intent.id;

    // Reject /vault scope and coarse permission tiers.
    let mut vault_params = base_intent_params("alice", "Bad scope", "/vault/keys", 11);
    assert_eq!(
        store.create_intent(vault_params.clone()),
        Err(IntentError::VaultScopeForbidden)
    );
    vault_params.scope_references = vec![String::from("high")];
    assert_eq!(
        store.create_intent(vault_params),
        Err(IntentError::CoarseTierForbidden)
    );

    // Mission 101 starts with worker-alpha and records verified partial receipt.
    let start = store
        .resume_intent(
            intent_id,
            "worker-alpha",
            Some(101),
            Some("rev-1"),
            true,
            20,
        )
        .expect("start mission 101");
    assert_eq!(start.state, IntentState::Running);
    let r1 = record_verified_file_receipt(
        &mut ledger,
        "op-m101",
        Some(101),
        "/work/app/lexer.rs",
        "rev-1",
        "rev-2",
        25,
    );
    store
        .attach_verified_receipt(intent_id, r1)
        .expect("attach r1");

    // worker-alpha fails -> handoff to replacement worker-beta on Mission 102.
    let handoff = store
        .handoff_intent(
            intent_id,
            "worker-beta",
            Some(102),
            Some("worker_alpha_oom"),
            true,
            40,
        )
        .expect("handoff to worker-beta");
    assert_eq!(handoff.intent_id, intent_id);
    assert_eq!(handoff.state, IntentState::Running);
    assert_eq!(handoff.active_worker, "worker-beta");
    assert_eq!(handoff.linked_missions, vec![101, 102]);

    // Prior worker-alpha is now fenced out; prior failure & receipt are preserved.
    assert_eq!(
        store.validate_worker_message(intent_id, start.attempt_id, "worker-alpha", 1),
        Err(IntentError::StaleWorkerMessage)
    );
    assert!(
        store
            .validate_worker_message(intent_id, handoff.attempt_id, "worker-beta", 1)
            .is_ok()
    );
    let snap = store.get(intent_id).expect("exists");
    assert_eq!(snap.linked_attempts.len(), 2);
    assert_eq!(snap.linked_attempts[0].state, AttemptState::Failed);
    assert_eq!(
        snap.linked_attempts[0].failure_reason.as_deref(),
        Some("worker_alpha_oom")
    );
    assert_eq!(snap.verified_receipt_ids, vec![r1]);

    // Transitioning to Completed strictly rejects missing, unverified, or mismatched receipts.
    assert_eq!(
        store.complete_intent(intent_id, 0, false, 50),
        Err(IntentError::MissingVerifiedReceipt)
    );
    assert_eq!(
        store.complete_intent(intent_id, 999, false, 50),
        Err(IntentError::UnverifiedReceipt)
    );
    let wrong_mission_receipt = record_verified_file_receipt(
        &mut ledger,
        "op-wrong-mission",
        Some(999),
        "/work/app/other.rs",
        "rev-2",
        "rev-3",
        52,
    );
    assert_eq!(
        store.complete_intent_with_ledger(intent_id, wrong_mission_receipt, &ledger, 55),
        Err(IntentError::ReceiptMismatch)
    );

    // Complete cleanly with verified Mission 102 receipt via Verifying -> Completed.
    let _ = store.begin_verifying(intent_id, 60).expect("verifying");
    let r2 = record_verified_file_receipt(
        &mut ledger,
        "op-m102",
        Some(102),
        "/work/app/parser.rs",
        "rev-2",
        "rev-3",
        65,
    );
    let ver = store
        .complete_intent_with_ledger(intent_id, r2, &ledger, 70)
        .expect("complete with verified receipt");
    let completed = store.get(intent_id).expect("completed");
    assert_eq!(completed.state, IntentState::Completed);
    assert_eq!(completed.state_version, ver);
    assert_eq!(completed.verified_receipt_ids, vec![r1, r2]);
    assert_eq!(completed.linked_mission_ids, vec![101, 102]);

    // Manual workflow runs 100% offline with zero AI/model involvement.
    let manual = store
        .create_intent(base_intent_params(
            "human-local",
            "Offline manual checklist release",
            "/work/docs",
            80,
        ))
        .expect("manual intent");
    let mid = manual.intent.id;
    let _ = store
        .resume_intent(mid, "manual-shell", None, Some("rev-doc-1"), true, 85)
        .expect("manual start");
    store
        .record_step_completed(mid, "edit-changelog", 90)
        .expect("manual step");
    let r_manual = record_verified_file_receipt(
        &mut ledger,
        "op-manual-doc",
        None,
        "/work/docs/CHANGELOG.md",
        "rev-doc-1",
        "rev-doc-2",
        95,
    );
    let _ = store
        .complete_intent_with_ledger(mid, r_manual, &ledger, 100)
        .expect("manual complete");
    let manual_done = store.get(mid).expect("manual done");
    assert_eq!(manual_done.state, IntentState::Completed);
    assert_eq!(manual_done.model_calls_during_wait(), 0);
}

#[test]
fn issue_352_scenario_2_reboot_restores_suspended_zero_grants_and_fences_stale_workers() {
    let mut store = IntentStore::new();
    let created = store
        .create_intent(base_intent_params(
            "bob",
            "Long-running refactor across reboot",
            "/work/kernel",
            10,
        ))
        .expect("create");
    let id = created.intent.id;
    let active = store
        .resume_intent(id, "worker-pre-boot", Some(201), Some("rev-k1"), true, 20)
        .expect("start");
    store.attach_owned_pid(id, 4040).expect("attach pid");
    let lease = store
        .acquire_service_lease(id, "service:build", 150, 25)
        .expect("acquire lease");
    assert!(!lease.released);

    // Second intent crashes mid-transition to Cancelled -> must reconcile to Cancelled.
    let cancelling = store
        .create_intent(base_intent_params("bob", "Aborted job", "/work/tmp", 30))
        .expect("create cancelling");
    let _ = store
        .resume_intent(cancelling.intent.id, "worker-c", None, None, true, 32)
        .expect("start cancelling");
    store
        .mark_pending_transition(
            cancelling.intent.id,
            IntentState::Cancelled,
            "user_cancelled_before_poweroff",
            35,
        )
        .expect("mark pending cancel");

    // Serialize before reboot: strictly zero grants and zero secrets in persisted image.
    let persisted = serialize_intent_store(&store);
    assert!(persisted.contains("schema_version=rustic-intent-v1"));
    for forbidden in [
        "grant_id=",
        "grant_token=",
        "live_grant=",
        "sk-",
        "password=",
    ] {
        assert!(!persisted.contains(forbidden), "unexpected {forbidden}");
    }
    // Tampered persistence with live grant or secret fails closed.
    let tampered = format!("{persisted}live_grant=999\n");
    assert_eq!(
        parse_intent_store(&tampered),
        Err(IntentError::SecretOrGrantForbidden)
    );

    // Reboot restoration!
    let (mut rebooted, report) =
        recover_store_from_text(&persisted, 500).expect("recover after reboot");
    assert_eq!(report.revived_grants, 0);
    assert_eq!(report.boot_generation, 2);
    assert!(report.suspended_intent_ids.contains(&id));
    assert!(
        report
            .reconciled_transition_ids
            .contains(&cancelling.intent.id)
    );
    assert!(report.released_lease_ids.contains(&lease.lease_id));

    let restored = rebooted.get(id).expect("restored intent");
    assert_eq!(restored.state, IntentState::Suspended);
    assert_eq!(rebooted.active_lease_count(id), 0);
    assert_eq!(rebooted.leases_for_intent(id)[0].release_count, 1);
    assert!(restored.linked_attempts[0].owned_pids.is_empty());
    assert_eq!(
        rebooted
            .get(cancelling.intent.id)
            .expect("reconciled")
            .state,
        IntentState::Cancelled
    );

    // Stale pre-reboot worker message is rejected!
    assert_eq!(
        rebooted.validate_worker_message(id, active.attempt_id, "worker-pre-boot", 1),
        Err(IntentError::StaleWorkerMessage)
    );

    // Unauthorized resume is rejected!
    assert_eq!(
        rebooted.resume_intent(
            id,
            "worker-post-boot",
            Some(201),
            Some("rev-k1"),
            false,
            510
        ),
        Err(IntentError::UnauthorizedResume)
    );
    assert_eq!(
        rebooted.get(id).expect("still suspended").state,
        IntentState::Suspended
    );

    // Authorized resume succeeds on boot_generation == 2 while old worker remains fenced.
    let resumed = rebooted
        .resume_intent(id, "worker-post-boot", Some(202), Some("rev-k1"), true, 520)
        .expect("authorized resume");
    assert_eq!(resumed.state, IntentState::Running);
    assert_eq!(
        rebooted.validate_worker_message(id, active.attempt_id, "worker-pre-boot", 1),
        Err(IntentError::StaleWorkerMessage)
    );
    assert!(
        rebooted
            .validate_worker_message(id, resumed.attempt_id, "worker-post-boot", 2)
            .is_ok()
    );
}

#[test]
fn issue_352_scenario_3_shared_service_cancellation_isolates_sibling_and_releases_once() {
    let mut store = IntentStore::new();
    let mut ledger = ReceiptLedger::new();

    let a = store
        .create_intent(base_intent_params(
            "carol",
            "Build frontend",
            "/work/web",
            10,
        ))
        .expect("create A")
        .intent
        .id;
    let b = store
        .create_intent(base_intent_params(
            "carol",
            "Build backend",
            "/work/api",
            10,
        ))
        .expect("create B")
        .intent
        .id;

    let _ = store
        .resume_intent(a, "worker-a", Some(301), None, true, 15)
        .expect("start A");
    let _ = store
        .resume_intent(b, "worker-b", Some(302), None, true, 15)
        .expect("start B");
    store.attach_owned_pid(a, 1001).expect("pid A");
    store.attach_owned_pid(b, 2001).expect("pid B");

    let lease_a = store
        .acquire_service_lease(a, "service:build-farm", 250, 20)
        .expect("lease A");
    let lease_b = store
        .acquire_service_lease(b, "service:build-farm", 300, 20)
        .expect("lease B");

    // Preserve evidence on A before cancelling.
    store
        .record_step_completed(a, "compile-assets", 22)
        .expect("step A");
    store
        .attach_verified_receipt(a, 777)
        .expect("evidence receipt A");

    // Cancel Intent A.
    let cancelled = store
        .cancel_intent(a, Some("superseded_by_new_pr"), 30)
        .expect("cancel A");
    assert_eq!(cancelled.state, IntentState::Cancelled);
    assert_eq!(cancelled.stopped_pids, vec![1001]);
    assert_eq!(cancelled.released_leases, 1);
    assert_eq!(cancelled.released_charge_minor, 250);

    // Intent A lease released strictly once and evidence preserved.
    let a_leases = store.leases_for_intent(a);
    assert_eq!(a_leases.len(), 1);
    assert_eq!(a_leases[0].lease_id, lease_a.lease_id);
    assert!(a_leases[0].released);
    assert_eq!(a_leases[0].release_count, 1);
    let rec_a = store.get(a).expect("A preserved");
    assert_eq!(rec_a.linked_mission_ids, vec![301]);
    assert_eq!(rec_a.verified_receipt_ids, vec![777]);
    assert_eq!(rec_a.completed_steps, vec![String::from("compile-assets")]);

    // Repeated cancel fails; subsequent reboot does NOT double-release A's lease.
    assert_eq!(
        store.cancel_intent(a, Some("again"), 31),
        Err(IntentError::InvalidTransition)
    );

    // Sibling Intent B sharing "service:build-farm" remains 100% usable!
    let rec_b = store.get(b).expect("B alive");
    assert_eq!(rec_b.state, IntentState::Running);
    assert_eq!(rec_b.linked_attempts[0].owned_pids, vec![2001]);
    assert!(store.is_service_usable_for(b, "service:build-farm"));
    let b_leases = store.leases_for_intent(b);
    assert_eq!(b_leases.len(), 1);
    assert_eq!(b_leases[0].lease_id, lease_b.lease_id);
    assert!(!b_leases[0].released);
    assert_eq!(b_leases[0].release_count, 0);

    // Sibling B can acquire an additional lease on the same service and complete cleanly.
    let lease_b2 = store
        .acquire_service_lease(b, "service:build-farm", 100, 35)
        .expect("sibling second lease");
    assert!(!lease_b2.released);
    let r_b = record_verified_file_receipt(
        &mut ledger,
        "op-b-done",
        Some(302),
        "/work/api/server.rs",
        "rev-1",
        "rev-2",
        40,
    );
    let _ = store
        .complete_intent_with_ledger(b, r_b, &ledger, 45)
        .expect("complete B");
    assert_eq!(store.get(b).expect("B done").state, IntentState::Completed);

    // Even after a later reboot recovery, every lease has release_count == 1 (strictly once).
    let _ = store.recover_after_reboot(100);
    for l in store.all_leases() {
        assert!(l.released);
        assert_eq!(l.release_count, 1, "lease {} double-released", l.lease_id);
    }
}

#[test]
fn issue_312_scenario_1_wrong_device_then_expected_device_with_duplicate_events() {
    let mut store = IntentStore::new();
    let id = store
        .create_intent(base_intent_params(
            "dave",
            "Flash and test hardware dev-board",
            "/work/fw",
            10,
        ))
        .expect("create")
        .intent
        .id;
    let _ = store
        .resume_intent(id, "fw-worker", Some(401), Some("rev-fw-9"), true, 20)
        .expect("start");
    store
        .record_step_completed(id, "build_firmware", 25)
        .expect("prior step");

    // Enter predicate-verified wait checkpoint after disconnecting test device X.
    let mut predicate = WaitPredicate::for_target("usb-dev-board");
    predicate.expected_model = Some(String::from("RusticBoard-X1"));
    predicate.expected_serial = Some(String::from("SN-0042"));
    predicate.expected_revision = Some(String::from("rev-fw-9"));

    let cp = store
        .enter_wait(
            id,
            NewWaitCheckpointParams {
                blocked_step: String::from("run_hardware_smoke"),
                dependencies: vec![String::from("build_firmware")],
                expected_event: WaitEventKind::DeviceConnected,
                verification_predicate: predicate,
                deadline_tick: 500,
                retry_limit: 3,
                resume_policy: ResumePolicy::ResumeWhenAuthorized,
                allow_independent_steps: true,
                now_tick: 30,
            },
        )
        .expect("enter wait");
    assert!(cp.inference_released);
    assert_eq!(cp.model_calls_during_wait, 0);
    assert_eq!(store.get(id).expect("waiting").state, IntentState::Waiting);

    // Model calls are strictly forbidden while waiting.
    assert_eq!(
        store.guard_model_dispatch(id),
        Err(IntentError::ModelCallForbiddenWhileWaiting)
    );

    // Independent steps proceed while dependent steps remain blocked.
    assert!(
        store
            .can_run_independent_step(id, "generate_release_notes", &["build_firmware"])
            .expect("indep check")
    );
    assert!(
        !store
            .can_run_independent_step(id, "publish_smoke_report", &["run_hardware_smoke"])
            .expect("dep check")
    );
    store
        .record_independent_step_complete(id, "generate_release_notes", &["build_firmware"], 35)
        .expect("run independent step");

    // 1) Attach DIFFERENT device model Y -> raw notification fires, predicate FAILS -> stays Waiting.
    let wrong_model = store
        .handle_wait_event(
            id,
            IncomingEvent {
                event_kind: WaitEventKind::DeviceConnected,
                event_target: String::from("usb-dev-board"),
                observed_model: Some(String::from("OtherBoard-Y9")),
                observed_serial: Some(String::from("SN-9999")),
                verified_payload: None,
                observed_value: None,
                current_revision: Some(String::from("rev-fw-9")),
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("evt-attach-y")),
                now_tick: 50,
            },
        )
        .expect("eval wrong model");
    assert_eq!(wrong_model.state, IntentState::Waiting);
    assert!(!wrong_model.predicate_matched);
    assert!(!wrong_model.resumed);
    assert_eq!(wrong_model.resume_count, 0);
    assert_eq!(wrong_model.model_calls_during_wait, 0);
    assert_eq!(wrong_model.idle_wakeups, 1);

    // 2) Attach same model but wrong serial -> still stays Waiting with bounded backoff.
    let wrong_serial = store
        .handle_wait_event(
            id,
            IncomingEvent {
                event_kind: WaitEventKind::DeviceConnected,
                event_target: String::from("usb-dev-board"),
                observed_model: Some(String::from("RusticBoard-X1")),
                observed_serial: Some(String::from("SN-WRONG")),
                verified_payload: None,
                observed_value: None,
                current_revision: Some(String::from("rev-fw-9")),
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("evt-attach-bad-serial")),
                now_tick: 70,
            },
        )
        .expect("eval wrong serial");
    assert_eq!(wrong_serial.state, IntentState::Waiting);
    assert_eq!(wrong_serial.resume_count, 0);
    assert_eq!(wrong_serial.idle_wakeups, 2);
    assert_eq!(wrong_serial.model_calls_during_wait, 0);

    // 3) Reconnect expected device X -> predicate VERIFIES -> resumes strictly ONCE!
    let expected_event = IncomingEvent {
        event_kind: WaitEventKind::DeviceConnected,
        event_target: String::from("usb-dev-board"),
        observed_model: Some(String::from("RusticBoard-X1")),
        observed_serial: Some(String::from("SN-0042")),
        verified_payload: Some(String::from("usb_ready")),
        observed_value: None,
        current_revision: Some(String::from("rev-fw-9")),
        permission_valid: true,
        cost_within_budget: true,
        event_id: Some(String::from("evt-attach-x-1")),
        now_tick: 120,
    };
    let resumed = store
        .handle_wait_event(id, expected_event.clone())
        .expect("eval expected device");
    assert_eq!(resumed.state, IntentState::Running);
    assert!(resumed.predicate_matched);
    assert!(resumed.resumed);
    assert!(!resumed.deduplicated);
    assert_eq!(resumed.resume_count, 1);
    assert_eq!(resumed.model_calls_during_wait, 0);
    assert_eq!(resumed.replayed_effects_count, 0);
    assert!(resumed.explanation.contains("usb-dev-board"));
    assert!(resumed.explanation.contains("run_hardware_smoke"));

    // 4) Duplicate events (same event_id AND fresh event_id after resolve) -> zero re-resume!
    let dup_same_id = store
        .handle_wait_event(id, expected_event.clone())
        .expect("dup same id");
    assert!(dup_same_id.deduplicated);
    assert!(!dup_same_id.resumed);
    assert_eq!(dup_same_id.resume_count, 1);
    assert_eq!(dup_same_id.model_calls_during_wait, 0);

    let mut second_delivery = expected_event;
    second_delivery.event_id = Some(String::from("evt-attach-x-2"));
    second_delivery.now_tick = 121;
    let dup_after_resolve = store
        .handle_wait_event(id, second_delivery)
        .expect("dup after resolve");
    assert!(dup_after_resolve.deduplicated);
    assert!(!dup_after_resolve.resumed);
    assert_eq!(dup_after_resolve.resume_count, 1);
    assert_eq!(dup_after_resolve.model_calls_during_wait, 0);

    let final_rec = store.get(id).expect("exists");
    assert!(
        final_rec
            .last_wake_explanation
            .as_deref()
            .unwrap_or("")
            .contains("predicate verified")
    );
    assert_eq!(final_rec.idle_wakeups(), 2);
}

#[test]
fn issue_312_scenario_2_revalidation_failures_cancel_before_wake_and_missed_deadline() {
    let mut store = IntentStore::new();

    // Helper to create a running intent with a completed prior step and active wait checkpoint.
    let setup_waiting =
        |store: &mut IntentStore, name: &str, deadline: u64, policy: ResumePolicy| {
            let id = store
                .create_intent(base_intent_params("eve", name, "/work/proj", 10))
                .expect("create")
                .intent
                .id;
            let _ = store
                .resume_intent(id, "worker-e", Some(500), Some("rev-10"), true, 15)
                .expect("start");
            store
                .record_step_completed(id, "step-1-side-effect", 18)
                .expect("prior step");
            let mut pred = WaitPredicate::for_target("ci-build-job");
            pred.expected_revision = Some(String::from("rev-10"));
            let _ = store
                .enter_wait(
                    id,
                    NewWaitCheckpointParams {
                        blocked_step: String::from("step-2-deploy"),
                        dependencies: vec![String::from("step-1-side-effect")],
                        expected_event: WaitEventKind::BuildComplete,
                        verification_predicate: pred,
                        deadline_tick: deadline,
                        retry_limit: 2,
                        resume_policy: policy,
                        allow_independent_steps: false,
                        now_tick: 20,
                    },
                )
                .expect("enter wait");
            id
        };

    // A) Permission expired while blocked -> Suspended with zero replay.
    let id_perm = setup_waiting(
        &mut store,
        "Perm expiry test",
        200,
        ResumePolicy::ResumeWhenAuthorized,
    );
    let ev_perm = store
        .handle_wait_event(
            id_perm,
            IncomingEvent {
                event_kind: WaitEventKind::BuildComplete,
                event_target: String::from("ci-build-job"),
                observed_model: None,
                observed_serial: None,
                verified_payload: None,
                observed_value: None,
                current_revision: Some(String::from("rev-10")),
                permission_valid: false,
                cost_within_budget: true,
                event_id: Some(String::from("evt-perm")),
                now_tick: 100,
            },
        )
        .expect("perm eval");
    assert_eq!(ev_perm.state, IntentState::Suspended);
    assert!(!ev_perm.resumed);
    assert_eq!(ev_perm.resume_count, 0);
    assert_eq!(ev_perm.replayed_effects_count, 0);
    assert!(
        store
            .get(id_perm)
            .expect("perm rec")
            .blockers
            .iter()
            .any(|b| b == "permission_expired")
    );

    // B) Code revision changed while blocked -> Suspended with zero replay.
    let id_rev = setup_waiting(
        &mut store,
        "Rev drift test",
        200,
        ResumePolicy::ResumeWhenAuthorized,
    );
    let ev_rev = store
        .handle_wait_event(
            id_rev,
            IncomingEvent {
                event_kind: WaitEventKind::BuildComplete,
                event_target: String::from("ci-build-job"),
                observed_model: None,
                observed_serial: None,
                verified_payload: None,
                observed_value: None,
                current_revision: Some(String::from("rev-11-drifted")),
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("evt-rev")),
                now_tick: 100,
            },
        )
        .expect("rev eval");
    assert_eq!(ev_rev.state, IntentState::Suspended);
    assert!(!ev_rev.resumed);
    assert_eq!(ev_rev.resume_count, 0);
    assert_eq!(ev_rev.replayed_effects_count, 0);
    assert!(
        store
            .get(id_rev)
            .expect("rev rec")
            .blockers
            .iter()
            .any(|b| b.contains("revision_changed"))
    );

    // C) Cancelled immediately before wake -> stays Cancelled with zero replay.
    let id_cancel = setup_waiting(
        &mut store,
        "Cancel race test",
        200,
        ResumePolicy::ResumeWhenAuthorized,
    );
    let _ = store
        .cancel_intent(id_cancel, Some("cancelled_right_before_wake"), 99)
        .expect("cancel before wake");
    let ev_cancel = store
        .handle_wait_event(
            id_cancel,
            IncomingEvent {
                event_kind: WaitEventKind::BuildComplete,
                event_target: String::from("ci-build-job"),
                observed_model: None,
                observed_serial: None,
                verified_payload: None,
                observed_value: None,
                current_revision: Some(String::from("rev-10")),
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("evt-after-cancel")),
                now_tick: 100,
            },
        )
        .expect("eval after cancel");
    assert_eq!(ev_cancel.state, IntentState::Cancelled);
    assert!(!ev_cancel.resumed);
    assert_eq!(ev_cancel.resume_count, 0);
    assert_eq!(ev_cancel.replayed_effects_count, 0);

    // D) Missed deadline -> Failed with explicit "deadline_missed" status and zero replay.
    let id_deadline = setup_waiting(
        &mut store,
        "Deadline test",
        150,
        ResumePolicy::ResumeWhenAuthorized,
    );
    let ev_late = store
        .handle_wait_event(
            id_deadline,
            IncomingEvent {
                event_kind: WaitEventKind::BuildComplete,
                event_target: String::from("ci-build-job"),
                observed_model: None,
                observed_serial: None,
                verified_payload: None,
                observed_value: None,
                current_revision: Some(String::from("rev-10")),
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("evt-late")),
                now_tick: 151,
            },
        )
        .expect("late eval");
    assert_eq!(ev_late.state, IntentState::Failed);
    assert!(!ev_late.resumed);
    assert_eq!(ev_late.resume_count, 0);
    assert_eq!(ev_late.replayed_effects_count, 0);
    assert!(ev_late.explanation.contains("deadline_missed"));
    assert!(
        store
            .get(id_deadline)
            .expect("failed rec")
            .blockers
            .iter()
            .any(|b| b == "deadline_missed")
    );

    // E) Timer-driven deadline sweep (`check_deadlines`) without external event.
    let id_timer = setup_waiting(
        &mut store,
        "Timer sweep test",
        180,
        ResumePolicy::ResumeWhenAuthorized,
    );
    let expired = store.check_deadlines(181);
    assert_eq!(expired, vec![id_timer]);
    assert_eq!(
        store.get(id_timer).expect("expired").state,
        IntentState::Failed
    );

    // F) NotifyOnly policy pauses cleanly for explicit resume; MemoryBelow threshold check works.
    let id_mem = store
        .create_intent(base_intent_params("eve", "Wait low mem", "/work/proj", 200))
        .expect("create mem")
        .intent
        .id;
    let _ = store
        .resume_intent(id_mem, "worker-m", None, None, true, 205)
        .expect("start mem");
    let mut mem_pred = WaitPredicate::for_target("system-ram");
    mem_pred.max_threshold = Some(512);
    let _ = store
        .enter_wait(
            id_mem,
            NewWaitCheckpointParams {
                blocked_step: String::from("compile-lto"),
                dependencies: Vec::new(),
                expected_event: WaitEventKind::MemoryBelow,
                verification_predicate: mem_pred,
                deadline_tick: 400,
                retry_limit: 2,
                resume_policy: ResumePolicy::NotifyOnly,
                allow_independent_steps: false,
                now_tick: 210,
            },
        )
        .expect("wait mem");
    let too_high = store
        .handle_wait_event(
            id_mem,
            IncomingEvent {
                event_kind: WaitEventKind::MemoryBelow,
                event_target: String::from("system-ram"),
                observed_model: None,
                observed_serial: None,
                verified_payload: None,
                observed_value: Some(1024),
                current_revision: None,
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("mem-1")),
                now_tick: 220,
            },
        )
        .expect("mem high");
    assert_eq!(too_high.state, IntentState::Waiting);
    let low_ok = store
        .handle_wait_event(
            id_mem,
            IncomingEvent {
                event_kind: WaitEventKind::MemoryBelow,
                event_target: String::from("system-ram"),
                observed_model: None,
                observed_serial: None,
                verified_payload: None,
                observed_value: Some(384),
                current_revision: None,
                permission_valid: true,
                cost_within_budget: true,
                event_id: Some(String::from("mem-2")),
                now_tick: 230,
            },
        )
        .expect("mem ok");
    assert_eq!(low_ok.state, IntentState::Suspended);
    assert!(low_ok.predicate_matched);
    assert!(!low_ok.resumed);
}
