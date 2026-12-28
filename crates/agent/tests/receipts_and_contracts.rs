// SPDX-License-Identifier: Apache-2.0
//! Integration tests covering `#308` Proof Receipts and `#309` Pre-Mission Agent Contracts.

use rustic_agent::{
    AgentContract, AgentKind, AgentPolicy, BuildExitCheck, CompletedEffectRecord,
    ContractAmendmentRequest, ContractError, ContractStatus, DestinationObservation,
    DispatchRequest, FileChangeCheck, MockDeployTarget, NewAgentContractParams,
    NewProofReceiptParams, PolicyScope, ProofReceipt, RECEIPT_SCHEMA_VERSION, ReceiptError,
    ReceiptLedger, ReceiptState, SubagentContractParams, TestResultCheck, VerificationMethod,
    authorize_dispatch, compute_plan_digest, derive_subagent_contract, export_redacted_receipts,
    parse_policy, render_contract_preview, render_contract_vs_receipts, render_receipt_summary,
    verify_build_exit_status, verify_file_change, verify_test_result,
};
use rustic_rbus::{
    ActionMask, AutonomyMode, ConfirmationPolicy, GrantId, GrantRecord, ResourceScope, SubjectId,
};

fn sample_receipt_params(op_id: &str, target: &str, rev: &str) -> NewProofReceiptParams {
    NewProofReceiptParams {
        operation_id: String::from(op_id),
        mission_id: Some(7),
        step_id: String::from("step-1"),
        attempt: 1,
        actor: String::from("coder"),
        authorized_target: String::from(target),
        input_revision: String::from(rev),
        started_tick: 100,
        expected_effect: String::from("apply verified change"),
        verification_method: VerificationMethod::FileChange,
    }
}

fn sample_policy() -> AgentPolicy {
    parse_policy(
        "\
format = rustic-agent-policy-v1

[rule coder-work]
agent = coder
kind = external_mcp
scope = /work/repo
actions = read, write
confirmation = none
max_ttl_ms = 3600000

[rule coder-mission]
agent = coder
kind = external_mcp
scope = service:mission
actions = read, snapshot
confirmation = none
max_ttl_ms = 3600000

[rule sub-work]
agent = sub-coder
kind = custom
scope = /work/repo
actions = read
confirmation = none
max_ttl_ms = 3600000

[rule sub-mission]
agent = sub-coder
kind = custom
scope = service:mission
actions = read, snapshot
confirmation = none
max_ttl_ms = 3600000
",
    )
    .unwrap()
}

fn grant_for(
    subject: SubjectId,
    id: u64,
    scope: ResourceScope,
    actions: ActionMask,
) -> GrantRecord {
    GrantRecord {
        id: GrantId(id),
        subject,
        scope,
        actions,
        autonomy: AutonomyMode::Delegated,
        confirmation: ConfirmationPolicy::None,
        issued_tick: 1,
        expires_tick: Some(500_000),
        generation: 1,
        revoked: false,
        revoked_tick: None,
        snapshot_name: None,
    }
}

fn sample_contract() -> AgentContract {
    let digest = compute_plan_digest("fix parser on branch", "rev-100", &["edit", "test"]);
    AgentContract::new_draft(NewAgentContractParams {
        contract_id: 1,
        plan_digest: digest,
        target_revision: String::from("rev-100"),
        objective: String::from("fix parser on branch"),
        actor: String::from("coder"),
        actor_kind: AgentKind::ExternalMcp,
        time_limit_ms: 45 * 60 * 1000,
        currency: String::from("EUR"),
        spend_ceiling_minor: 150,
        readable_scopes: vec![String::from("/work/repo")],
        writable_scopes: vec![String::from("/missions/7")],
        allowed_hosts: vec![String::from("ci.example.test")],
        allowed_effects: vec![String::from("branch_write"), String::from("run_tests")],
        exclusions: vec![String::from("/prod"), String::from("prod.example.test")],
        success_checks: vec![String::from("cargo test passes on rev-100")],
        recovery_limits: vec![String::from("abort on unknown status")],
        irreversible_actions: vec![String::from("external_release")],
        affected_recipients: vec![String::from("ci-maintainers@example.test")],
        unresolved_requirements: vec![String::from("confirm branch target")],
    })
    .unwrap()
}

#[test]
fn all_eight_receipt_states_and_strict_model_vs_observation_separation() {
    let all = [
        ReceiptState::Pending,
        ReceiptState::Running,
        ReceiptState::ExecutedUnverified,
        ReceiptState::Verified,
        ReceiptState::Failed,
        ReceiptState::PartiallyCompleted,
        ReceiptState::Unknown,
        ReceiptState::Reverted,
    ];
    for st in all {
        assert_eq!(ReceiptState::parse(st.as_str()), Some(st));
    }

    let mut ledger = ReceiptLedger::new();
    let r = ledger
        .create_receipt(sample_receipt_params(
            "op-file-1",
            "/missions/7/main.rs",
            "rev-1",
        ))
        .unwrap();
    assert_eq!(r.schema_version, RECEIPT_SCHEMA_VERSION);
    assert_eq!(r.state, ReceiptState::Pending);

    r.mark_running();
    r.set_model_statement("I wrote the file and all tests passed.");
    assert_eq!(r.state, ReceiptState::Running);
    assert!(r.destination_observation.is_none());

    // Request accepted without observed revision stays ExecutedUnverified.
    assert_eq!(
        verify_file_change(
            r,
            &FileChangeCheck {
                service_name: String::from("vfs"),
                expected_revision: String::from("rev-2"),
                observed_revision: None,
                request_accepted: true,
                detail: String::from("write queued"),
            },
            105,
        ),
        ReceiptState::ExecutedUnverified
    );

    // Mismatched observed revision fails cleanly.
    assert_eq!(
        verify_file_change(
            r,
            &FileChangeCheck {
                service_name: String::from("vfs"),
                expected_revision: String::from("rev-2"),
                observed_revision: Some(String::from("rev-1")),
                request_accepted: true,
                detail: String::from("stale generation"),
            },
            107,
        ),
        ReceiptState::Failed
    );

    // Exact observed revision verifies completion.
    assert_eq!(
        verify_file_change(
            r,
            &FileChangeCheck {
                service_name: String::from("vfs"),
                expected_revision: String::from("rev-2"),
                observed_revision: Some(String::from("rev-2")),
                request_accepted: true,
                detail: String::from("stat generation matched"),
            },
            110,
        ),
        ReceiptState::Verified
    );
}

#[test]
fn build_test_verifiers_and_revision_change_marks_earlier_receipt_stale() {
    let mut ledger = ReceiptLedger::new();
    let build_id = ledger
        .create_receipt(sample_receipt_params("op-build-1", "/missions/7", "rev-10"))
        .unwrap()
        .receipt_id;
    let b = ledger.get_mut(build_id).unwrap();
    assert_eq!(
        verify_build_exit_status(
            b,
            &BuildExitCheck {
                service_name: String::from("cargo"),
                exit_code: Some(0),
                artifact_observed: false,
                artifact_revision: Some(String::from("rev-10")),
                request_accepted: true,
                detail: String::from("artifact missing"),
            },
            120,
        ),
        ReceiptState::PartiallyCompleted
    );
    assert_eq!(
        verify_build_exit_status(
            b,
            &BuildExitCheck {
                service_name: String::from("cargo"),
                exit_code: Some(0),
                artifact_observed: true,
                artifact_revision: Some(String::from("rev-10")),
                request_accepted: true,
                detail: String::from("artifact verified"),
            },
            125,
        ),
        ReceiptState::Verified
    );

    let test_id = ledger
        .create_receipt(sample_receipt_params("op-test-1", "/missions/7", "rev-10"))
        .unwrap()
        .receipt_id;
    let t = ledger.get_mut(test_id).unwrap();
    assert_eq!(
        verify_test_result(
            t,
            &TestResultCheck {
                service_name: String::from("rustic-test"),
                tested_revision: String::from("rev-10"),
                passed: 24,
                failed: 0,
                skipped: 0,
                request_accepted: true,
                observed_run: true,
            },
            130,
        ),
        ReceiptState::Verified
    );

    // Changing tested revision marks earlier receipts stale while preserving Verified + input_revision.
    assert_eq!(ledger.mark_stale_for_target("/missions/7", "rev-11"), 2);
    let t_after = ledger.get(test_id).unwrap();
    assert!(t_after.historical_stale);
    assert_eq!(t_after.state, ReceiptState::Verified);
    assert_eq!(t_after.input_revision, "rev-10");
}

#[test]
fn mock_deploy_dropped_response_reconciles_once_and_no_endpoint_pauses_unknown() {
    let mut target_with_ep = MockDeployTarget::new("staging-deploy", true);
    let mut r1 =
        ProofReceipt::new(1, sample_receipt_params("deploy-op-42", "staging", "rev-7")).unwrap();
    assert_eq!(
        target_with_ep.execute_with_dropped_response(&mut r1, "rev-8", 200),
        ReceiptState::ExecutedUnverified
    );
    assert_eq!(target_with_ep.dispatch_count, 1);

    assert_eq!(
        target_with_ep.reconcile_by_operation_id(&mut r1, 210),
        Ok(ReceiptState::Verified)
    );
    assert_eq!(target_with_ep.dispatch_count, 1);
    assert!(!r1.dependent_work_paused);
    assert!(!r1.requires_human_confirmation_before_retry);

    let mut target_no_ep = MockDeployTarget::new("legacy-webhook", false);
    let mut r2 =
        ProofReceipt::new(2, sample_receipt_params("deploy-op-99", "legacy", "rev-7")).unwrap();
    assert_eq!(
        target_no_ep.execute_with_dropped_response(&mut r2, "rev-8", 220),
        ReceiptState::Unknown
    );
    assert!(r2.dependent_work_paused);
    assert!(r2.requires_human_confirmation_before_retry);
    assert!(!r2.can_auto_retry());
    assert_eq!(
        r2.prepare_retry(false),
        Err(ReceiptError::RetryBlockedRequiresHumanConfirmation)
    );
    assert_eq!(r2.prepare_retry(true), Ok(2));
    assert_eq!(
        target_no_ep.reconcile_by_operation_id(&mut r2, 225),
        Ok(ReceiptState::Unknown)
    );
    assert_eq!(target_no_ep.dispatch_count, 1);
}

#[test]
fn compensation_preserves_original_outcome_and_export_strictly_redacts_secrets() {
    let mut ledger = ReceiptLedger::new();
    let orig_id = ledger
        .create_receipt(sample_receipt_params(
            "op-secret",
            "/vault/keys/prod.pem",
            "rev-1",
        ))
        .unwrap()
        .receipt_id;
    {
        let r = ledger.get_mut(orig_id).unwrap();
        r.set_model_statement(
            "used sk-live-secret123 and ghp_abcd1234 with Bearer jwtToken999 token=tokval password=hunter2",
        );
        r.mark_verified(
            DestinationObservation {
                service_name: String::from("deploy"),
                observed_state: String::from("ok"),
                observed_revision: Some(String::from("rev-2")),
                status_code: Some(200),
                detail: String::from(
                    "read /vault/secret.key token=abc123 password=mypw Bearer hdrtok",
                ),
            },
            300,
        );
    }
    let comp_id = ledger
        .compensate(
            orig_id,
            "op-comp-1",
            "admin",
            "reverted /vault/secret.key",
            310,
        )
        .unwrap();
    let orig = ledger.get(orig_id).unwrap();
    assert_eq!(orig.state, ReceiptState::Reverted);
    assert_eq!(orig.original_outcome, Some(ReceiptState::Verified));
    assert_eq!(orig.compensation_receipt_id, Some(comp_id));

    ledger
        .record_skipped_step("step-opt", "skipped because /vault/a token=secret", 320)
        .unwrap();

    let exported = export_redacted_receipts(ledger.receipts(), ledger.skipped_steps());
    let summary = render_receipt_summary(ledger.receipts(), ledger.skipped_steps());
    for text in [&exported, &summary] {
        for forbidden in [
            "sk-live-secret123",
            "ghp_abcd1234",
            "jwtToken999",
            "hdrtok",
            "tokval",
            "abc123",
            "hunter2",
            "mypw",
            "/vault/keys/prod.pem",
            "/vault/secret.key",
            "/vault/a",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}:\n{text}");
        }
    }
    assert!(exported.contains("schema_version=rustic-receipt-v1"));
    assert!(exported.contains("original_outcome=verified"));
    assert!(summary.contains("[ORIG=verified COMP=#2]"));
}

#[test]
fn contract_preview_narrowing_intersection_and_stale_rejection() {
    let mut contract = sample_contract();
    let preview = render_contract_preview(&contract);
    assert!(preview.contains("45m"));
    assert!(preview.contains("EUR 1.50"));
    assert!(preview.contains("UNRESOLVED REQUIREMENTS: confirm branch target"));
    assert!(preview.contains("AFFECTED RECIPIENTS: ci-maintainers@example.test"));
    assert!(preview.contains("IRREVERSIBLE ACTIONS: external_release"));

    assert_eq!(
        contract.approve(100),
        Err(ContractError::UnresolvedRequirementsPresent)
    );
    contract.unresolved_requirements.clear();
    contract.approve(100).unwrap();

    let policy = sample_policy();
    let subj = SubjectId::new(1, 50);
    let grants = vec![
        grant_for(
            subj,
            1,
            ResourceScope::Workspace(String::from("/work/repo")),
            ActionMask::READ | ActionMask::WRITE,
        ),
        grant_for(
            subj,
            2,
            ResourceScope::Service(String::from("mission")),
            ActionMask::READ | ActionMask::SNAPSHOT,
        ),
    ];

    // Allowed branch write succeeds.
    assert!(
        authorize_dispatch(
            &contract,
            &policy,
            &grants,
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/missions/7/lib.rs")),
                host: Some("ci.example.test"),
                effect: "branch_write",
                current_target_revision: "rev-100",
                current_plan_digest: contract.plan_digest,
                estimated_cost_minor: 50,
                now_tick: 110,
            },
        )
        .is_ok()
    );

    // Narrowing-only: policy allows /work/repo WRITE, contract restricts writes to branch only.
    assert_eq!(
        authorize_dispatch(
            &contract,
            &policy,
            &grants,
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/work/repo/lib.rs")),
                host: None,
                effect: "branch_write",
                current_target_revision: "rev-100",
                current_plan_digest: contract.plan_digest,
                estimated_cost_minor: 10,
                now_tick: 110,
            },
        ),
        Err(ContractError::ScopeDenied)
    );

    // Exclusion blocks prod host & prod path even if policy permitted.
    assert_eq!(
        authorize_dispatch(
            &contract,
            &policy,
            &grants,
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/prod/app.rs")),
                host: Some("prod.example.test"),
                effect: "branch_write",
                current_target_revision: "rev-100",
                current_plan_digest: contract.plan_digest,
                estimated_cost_minor: 10,
                now_tick: 110,
            },
        ),
        Err(ContractError::ExcludedByContract)
    );

    // Never grants what AgentPolicy forbids.
    assert_eq!(
        authorize_dispatch(
            &contract,
            &AgentPolicy::empty(),
            &grants,
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/missions/7/lib.rs")),
                host: None,
                effect: "branch_write",
                current_target_revision: "rev-100",
                current_plan_digest: contract.plan_digest,
                estimated_cost_minor: 10,
                now_tick: 110,
            },
        ),
        Err(ContractError::PolicyDenied)
    );

    // Stale target revision & stale plan digest both rejected.
    assert_eq!(
        authorize_dispatch(
            &contract,
            &policy,
            &grants,
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/missions/7/lib.rs")),
                host: None,
                effect: "branch_write",
                current_target_revision: "rev-101",
                current_plan_digest: contract.plan_digest,
                estimated_cost_minor: 10,
                now_tick: 110,
            },
        ),
        Err(ContractError::StaleTargetRevision)
    );
    assert_eq!(
        authorize_dispatch(
            &contract,
            &policy,
            &grants,
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/missions/7/lib.rs")),
                host: None,
                effect: "branch_write",
                current_target_revision: "rev-100",
                current_plan_digest: [0xAB; 32],
                estimated_cost_minor: 10,
                now_tick: 110,
            },
        ),
        Err(ContractError::StalePlanDigest)
    );
}

#[test]
fn amendment_subagent_limits_and_cancel_midway_preserve_completed_effects() {
    let mut contract = sample_contract();
    contract.unresolved_requirements.clear();
    contract.approve(100).unwrap();
    contract.record_spend(100).unwrap();

    assert_eq!(
        contract.apply_amendment(
            ContractAmendmentRequest {
                reviewer: String::new(),
                reason: String::from("need budget"),
                new_spend_ceiling_minor: Some(300),
                ..Default::default()
            },
            120
        ),
        Err(ContractError::AmendmentReviewRequired)
    );
    contract
        .apply_amendment(
            ContractAmendmentRequest {
                reviewer: String::from("alice"),
                reason: String::from("allow staging host and raise cap"),
                add_hosts: vec![String::from("staging.example.test")],
                new_spend_ceiling_minor: Some(250),
                ..Default::default()
            },
            125,
        )
        .unwrap();
    assert_eq!(contract.version, 2);
    assert_eq!(contract.amendments.len(), 1);
    assert_eq!(contract.remaining_budget_minor(), 150);

    // Over-budget and unapproved-host subagent contracts rejected.
    assert_eq!(
        derive_subagent_contract(
            &contract,
            SubagentContractParams {
                child_contract_id: 2,
                child_actor: String::from("sub-coder"),
                child_actor_kind: AgentKind::Custom,
                child_objective: String::from("run subset"),
                requested_time_limit_ms: 10 * 60 * 1000,
                requested_spend_ceiling_minor: 200,
                requested_readable_scopes: vec![String::from("/work/repo")],
                requested_writable_scopes: vec![String::from("/missions/7")],
                requested_hosts: vec![String::from("ci.example.test")],
                requested_effects: vec![String::from("run_tests")],
                now_tick: 200,
            },
        ),
        Err(ContractError::SubagentExceedsParentLimits)
    );
    assert_eq!(
        derive_subagent_contract(
            &contract,
            SubagentContractParams {
                child_contract_id: 2,
                child_actor: String::from("sub-coder"),
                child_actor_kind: AgentKind::Custom,
                child_objective: String::from("run subset"),
                requested_time_limit_ms: 10 * 60 * 1000,
                requested_spend_ceiling_minor: 50,
                requested_readable_scopes: vec![String::from("/work/repo")],
                requested_writable_scopes: vec![String::from("/missions/7")],
                requested_hosts: vec![String::from("evil.example.test")],
                requested_effects: vec![String::from("run_tests")],
                now_tick: 200,
            },
        ),
        Err(ContractError::SubagentHostNotSubset)
    );

    let child = derive_subagent_contract(
        &contract,
        SubagentContractParams {
            child_contract_id: 2,
            child_actor: String::from("sub-coder"),
            child_actor_kind: AgentKind::Custom,
            child_objective: String::from("run subset"),
            requested_time_limit_ms: 10 * 60 * 1000,
            requested_spend_ceiling_minor: 50,
            requested_readable_scopes: vec![String::from("/work/repo")],
            requested_writable_scopes: vec![String::from("/missions/7")],
            requested_hosts: vec![String::from("staging.example.test")],
            requested_effects: vec![String::from("run_tests")],
            now_tick: 200,
        },
    )
    .unwrap();
    assert_eq!(child.parent_contract_id, Some(1));
    assert_eq!(child.spend_ceiling_minor, 50);

    // Mid-way cancellation cancels pending steps, blocks new dispatch, preserves completed effects.
    contract.add_pending_step("step-1");
    contract.add_pending_step("step-2");
    contract.record_completed_effect(
        Some("step-1"),
        CompletedEffectRecord {
            operation_id: String::from("op-1"),
            target: String::from("/missions/7/lib.rs"),
            effect: String::from("branch_write"),
            receipt_id: Some(1),
            completed_tick: 210,
        },
    );
    let report = contract.cancel_midway("operator stop", 220).unwrap();
    assert_eq!(contract.status, ContractStatus::Cancelled);
    assert_eq!(report.cancelled_pending_steps, vec![String::from("step-2")]);
    assert_eq!(report.preserved_completed_effects.len(), 1);
    assert_eq!(contract.completed_effects.len(), 1);

    let subj = SubjectId::new(1, 50);
    assert_eq!(
        authorize_dispatch(
            &contract,
            &sample_policy(),
            &[grant_for(
                subj,
                1,
                ResourceScope::Service(String::from("mission")),
                ActionMask::SNAPSHOT,
            )],
            &DispatchRequest {
                actor: "coder",
                actor_kind: AgentKind::ExternalMcp,
                subject: subj,
                action: ActionMask::WRITE,
                scope: &PolicyScope::Workspace(String::from("/missions/7/lib.rs")),
                host: None,
                effect: "branch_write",
                current_target_revision: "rev-100",
                current_plan_digest: contract.plan_digest,
                estimated_cost_minor: 5,
                now_tick: 225,
            },
        ),
        Err(ContractError::ContractCancelled)
    );

    let mut r = ProofReceipt::new(
        1,
        sample_receipt_params("op-1", "/missions/7/lib.rs", "rev-100"),
    )
    .unwrap();
    r.mark_verified(
        DestinationObservation {
            service_name: String::from("vfs"),
            observed_state: String::from("matched"),
            observed_revision: Some(String::from("rev-100")),
            status_code: Some(0),
            detail: String::from("ok"),
        },
        210,
    );
    let cmp = render_contract_vs_receipts(&contract, &[r], &[]);
    assert!(cmp.contains("fresh_verified=1"));
    assert!(cmp.contains("Preserved completed external effects:"));
}
