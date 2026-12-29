// SPDX-License-Identifier: Apache-2.0
//! `#249` WP5 (event-driven automation + 2 pilot workflows) and opening failing cart-test
//! end-to-end user story acceptance tests.

use std::collections::BTreeMap;

use rustic_agent::{
    AUTOMATION_SCHEMA, AgentRole, AiRouter, AiRouterError, AutomationEngine, AutomationEnvironment,
    AutomationEvent, AutomationEventSource, AutomationGrant, AutomationRule, AutomationRunOutcome,
    AutomationSchedule, ConfirmationRequirement, ExternalEffectStatus, InferenceRequest,
    MissedSchedulePolicy, MultiAgentError, NewRootTaskParams, PilotWorkflowKind, PricingModel,
    ProviderBehavior, ProviderCapabilities, ProviderEndpoint, ProviderKind, TaskGraph, TaskState,
    TransportCredential, restore_automation_after_reboot, restore_graph_after_reboot,
    serialize_automation_rules, serialize_task_graph,
};
use rustic_rbus::ActionMask;

use super::{SHA, child_params, provider};

fn auto_event(
    id: &str,
    src: AutomationEventSource,
    path: &str,
    tick: u64,
    origin_rule: Option<u64>,
    idem: Option<&str>,
) -> AutomationEvent {
    AutomationEvent {
        event_id: String::from(id),
        source: src,
        path: String::from(path),
        content_digest_hex: String::from(SHA),
        occurred_tick: tick,
        origin_rule_id: origin_rule,
        idempotency_key: idem.map(String::from),
    }
}

#[test]
fn wp5_event_driven_automation_pilots_guards_schedules_reboot_and_reconciliation() {
    let mut engine = AutomationEngine::new(4);
    let p1 = AutomationRule::pilot_isolated_test_run(
        1,
        "alice",
        "/work/shop",
        "cargo test --offline",
        10,
        10_000,
    )
    .unwrap();
    let p2 = AutomationRule::pilot_invoice_filing_proposal(
        2,
        "alice",
        "/home/alice/Downloads",
        "/home/alice/Accounting",
        10,
        10_000,
    )
    .unwrap();
    assert_eq!(p1.schema_version, AUTOMATION_SCHEMA);
    engine.register_rule(p1).unwrap();
    engine.register_rule(p2).unwrap();
    for (rid, gid) in [(1, 501), (2, 502)] {
        engine
            .grant_rule_authority(AutomationGrant {
                rule_id: rid,
                grant_id: gid,
                allowed_actions: ActionMask::READ.union(ActionMask::EXEC),
                expires_tick: 5_000,
                hardware_confirmed: true,
            })
            .unwrap();
    }

    // Dry-run and pause toggles.
    engine.set_dry_run(1, true).unwrap();
    engine
        .enqueue_event(auto_event(
            "evt-dry",
            AutomationEventSource::WorkspaceFileChange,
            "/work/shop/cart.rs",
            50,
            None,
            Some("idem-dry"),
        ))
        .unwrap();
    assert_eq!(
        engine.process_queue(AutomationEnvironment::default(), 50)[0].outcome,
        AutomationRunOutcome::DryRunPreview
    );
    engine.set_dry_run(1, false).unwrap();
    engine.pause_rule(1, true).unwrap();
    engine
        .enqueue_event(auto_event(
            "evt-paused",
            AutomationEventSource::WorkspaceFileChange,
            "/work/shop/cart.rs",
            60,
            None,
            Some("idem-p"),
        ))
        .unwrap();
    assert_eq!(
        engine.process_queue(AutomationEnvironment::default(), 60)[0].outcome,
        AutomationRunOutcome::BlockedPausedOrExpired
    );
    engine.pause_rule(1, false).unwrap();

    // Pilot 1 isolated run, dedup, debounce, anti-self-trigger loop, Pilot 2 invoice proposal, queue bound.
    assert!(
        engine
            .enqueue_event(auto_event(
                "evt-1",
                AutomationEventSource::WorkspaceFileChange,
                "/work/shop/cart.rs",
                100,
                None,
                Some("idem-1"),
            ))
            .unwrap()
    );
    assert!(
        !engine
            .enqueue_event(auto_event(
                "evt-1",
                AutomationEventSource::WorkspaceFileChange,
                "/work/shop/cart.rs",
                101,
                None,
                Some("idem-1"),
            ))
            .unwrap()
    );
    engine
        .enqueue_event(auto_event(
            "evt-2",
            AutomationEventSource::WorkspaceFileChange,
            "/work/shop/cart.rs",
            110,
            None,
            Some("idem-2"),
        ))
        .unwrap();
    engine
        .enqueue_event(auto_event(
            "evt-3",
            AutomationEventSource::WorkspaceFileChange,
            "/work/shop/cart.rs",
            115,
            Some(1),
            Some("idem-loop"),
        ))
        .unwrap();
    engine
        .enqueue_event(auto_event(
            "evt-4",
            AutomationEventSource::DownloadCompleted,
            "/home/alice/Downloads/invoice-2026.pdf",
            120,
            None,
            Some("idem-inv"),
        ))
        .unwrap();
    assert_eq!(
        engine.enqueue_event(auto_event(
            "evt-5",
            AutomationEventSource::DownloadCompleted,
            "/home/alice/Downloads/invoice-overflow.pdf",
            121,
            None,
            None,
        )),
        Err(MultiAgentError::QueueFull)
    );

    let runs = engine.process_queue(AutomationEnvironment::default(), 120);
    assert_eq!(runs[0].outcome, AutomationRunOutcome::ExecutedIsolated);
    assert!(runs[0].isolated_branch_only && !runs[0].original_file_modified);
    assert_eq!(runs[1].outcome, AutomationRunOutcome::SkippedDebounced);
    assert_eq!(
        runs[2].outcome,
        AutomationRunOutcome::BlockedSelfTriggerLoop
    );
    assert_eq!(runs[3].outcome, AutomationRunOutcome::ProposalCreated);
    assert!(!runs[3].transmitted_externally && !runs[3].original_file_modified);

    // Uncertain external effect reconciliation blocks blind retries until reconciled.
    engine
        .mark_uncertain_external_effect("idem-1", "dropped ack")
        .unwrap();
    engine
        .enqueue_event(auto_event(
            "evt-retry",
            AutomationEventSource::WorkspaceFileChange,
            "/work/shop/cart.rs",
            300,
            None,
            Some("idem-1"),
        ))
        .unwrap();
    assert_eq!(
        engine.process_queue(AutomationEnvironment::default(), 300)[0].outcome,
        AutomationRunOutcome::BlockedUncertainEffect
    );
    assert_eq!(
        engine.reconcile_uncertain_effect("idem-1", true).unwrap(),
        ExternalEffectStatus::ReconciledAlreadyApplied
    );

    // Timezone shift, missed schedule, locked session & offline handling.
    let mut sched_rule = AutomationRule {
        schema_version: String::from(AUTOMATION_SCHEMA),
        rule_id: 3,
        owner: String::from("alice"),
        name: String::from("nightly_sync"),
        event_source: AutomationEventSource::ScheduleTick,
        path_filter_prefix: String::from("/work/shop"),
        filename_contains: None,
        workflow: PilotWorkflowKind::CustomMissionTemplate {
            template_id: String::from("sync"),
            requires_network: true,
            mutates_original: false,
        },
        scope: String::from("/work/shop"),
        confirmation_policy: ConfirmationRequirement::HumanConfirmationRequired,
        schedule: Some(AutomationSchedule {
            interval_ticks: 100,
            next_run_tick: 500,
            timezone_offset_minutes: 0,
            missed_policy: MissedSchedulePolicy::RunOnceOnWake,
            run_while_locked: false,
            allow_offline: false,
        }),
        expires_tick: 10_000,
        limits: Default::default(),
        dry_run: false,
        paused: false,
        created_tick: 10,
    };
    engine.register_rule(sched_rule.clone()).unwrap();
    engine
        .grant_rule_authority(AutomationGrant {
            rule_id: 3,
            grant_id: 503,
            allowed_actions: ActionMask::READ,
            expires_tick: 5_000,
            hardware_confirmed: true,
        })
        .unwrap();
    assert_eq!(
        engine.evaluate_schedules(
            AutomationEnvironment {
                session_locked: true,
                offline: false,
                timezone_offset_minutes: 60,
            },
            650,
        )[0]
        .outcome,
        AutomationRunOutcome::BlockedLockedSession
    );
    sched_rule.rule_id = 4;
    sched_rule.schedule.as_mut().unwrap().missed_policy = MissedSchedulePolicy::SkipMissed;
    engine.register_rule(sched_rule).unwrap();
    engine
        .grant_rule_authority(AutomationGrant {
            rule_id: 4,
            grant_id: 504,
            allowed_actions: ActionMask::READ,
            expires_tick: 5_000,
            hardware_confirmed: true,
        })
        .unwrap();
    assert_eq!(
        engine.evaluate_schedules(
            AutomationEnvironment {
                session_locked: false,
                offline: true,
                timezone_offset_minutes: 60,
            },
            700,
        )[0]
        .outcome,
        AutomationRunOutcome::MissedScheduleSkipped
    );

    // Rules persisted separately from grants (`revived_grants == 0` on reboot).
    let rules_text = serialize_automation_rules(&engine);
    assert!(rules_text.contains("grants_persisted=0") && !rules_text.contains("501"));
    let (mut rebooted, report) = restore_automation_after_reboot(&rules_text).unwrap();
    assert_eq!((report.restored_rules, report.revived_grants), (4, 0));
    rebooted
        .enqueue_event(auto_event(
            "evt-boot",
            AutomationEventSource::WorkspaceFileChange,
            "/work/shop/cart.rs",
            1000,
            None,
            None,
        ))
        .unwrap();
    assert_eq!(
        rebooted.process_queue(AutomationEnvironment::default(), 1000)[0].outcome,
        AutomationRunOutcome::BlockedNoLiveGrant
    );
}

#[test]
fn issue249_opening_failing_cart_test_end_to_end_user_story() {
    // 1. Clean Edition manual path works with zero AI enabled.
    let mut router = AiRouter::new(16_384, 4_096);
    router.clean_edition_ai_disabled = true;
    let mut initial = BTreeMap::new();
    initial.insert(
        String::from("/work/store/src/cart.rs"),
        String::from("pub fn discount(c: u64) -> u64 { c } // BUG"),
    );
    initial.insert(
        String::from("/work/store/README.md"),
        String::from("# Store\nInitial"),
    );
    let mut graph = TaskGraph::new(900, initial);
    assert!(
        router
            .local_guard
            .manual_workflow_status("clean_manual")
            .manual_operations_available
    );
    graph
        .record_human_live_edit("/work/store/README.md", "# Store\nHuman manual edit")
        .unwrap();

    // 2. Local-only AI mission (`LocalOnly`) with cloud bait registered.
    router.clean_edition_ai_disabled = false;
    router
        .register_provider(
            provider(
                "local-coder",
                ProviderKind::DeterministicFixture,
                ProviderEndpoint::local_in_process(),
                ProviderCapabilities::generative(16_384, 2048),
                PricingModel::ZeroLocal,
            ),
            None,
            ProviderBehavior::DeterministicReply {
                prefix: String::from("fix_cart"),
                stream_chunks: Vec::new(),
                latency_ticks: 2,
            },
        )
        .unwrap();
    router
        .register_provider(
            provider(
                "cloud-bait",
                ProviderKind::CloudOptIn,
                ProviderEndpoint::cloud("cloud.bait.example", 443),
                ProviderCapabilities::generative(65_536, 4096),
                PricingModel::KnownRate {
                    input_per_1k_minor: 10,
                    output_per_1k_minor: 20,
                    currency: String::from("EUR"),
                },
            ),
            Some(TransportCredential::new("bait", "Bearer", "sk-BAIT-SECRET-777").unwrap()),
            ProviderBehavior::default(),
        )
        .unwrap();
    let mut req = InferenceRequest::local_only(
        1,
        Some(900),
        "rustic-agent",
        "Fix cart_discount_10pct",
        100,
        500,
    );
    req.requires_generation = true;
    assert_eq!(
        router.dispatch(&req, 101).unwrap().provider_id,
        "local-coder"
    );
    assert_eq!(
        (
            router.metrics.outbound_requests,
            router.metrics.outbound_bytes
        ),
        (0, 0)
    );

    // 3. Planner -> Worker (fixes cart.rs in isolated branch) -> ReadOnlyReviewer;
    //    concurrent human edit preserved; stale review rejected on drift.
    let rw = ActionMask::READ.union(ActionMask::WRITE);
    graph
        .add_root_task(NewRootTaskParams {
            task_id: 1,
            role: AgentRole::Planner,
            actor_id: String::from("cart-planner"),
            title: String::from("Fix cart test"),
            input_revision: String::from("git-abc1"),
            base_revision: String::from("git-abc1"),
            scopes: vec![String::from("/work/store")],
            allowed_actions: rw.union(ActionMask::EXEC),
            grant_ids: vec![9001],
            created_tick: 100,
            deadline_tick: 1000,
            grant_expires_tick: 900,
            max_retries: 2,
        })
        .unwrap();
    graph
        .add_child_task(
            child_params(
                2,
                1,
                AgentRole::Worker,
                "cart-worker",
                "/work/store/src",
                rw,
                vec![9001],
                800,
            ),
            105,
        )
        .unwrap();
    graph
        .add_child_task(
            child_params(
                3,
                1,
                AgentRole::ReadOnlyReviewer,
                "cart-rev1",
                "/work/store/src",
                ActionMask::READ,
                vec![9001],
                800,
            ),
            105,
        )
        .unwrap();
    graph.start_task(2, 110).unwrap();
    graph
        .write_in_branch(
            2,
            "/work/store/src/cart.rs",
            "pub fn discount(c: u64) -> u64 { c * 9 / 10 }",
            115,
        )
        .unwrap();
    graph
        .record_tested_revision(2, "cargo-test-cart-green-1")
        .unwrap();
    graph
        .submit_review(3, 2, true, "verified green", 120)
        .unwrap();

    graph
        .record_human_live_edit("/work/store/README.md", "# Store\nHuman release note")
        .unwrap();
    graph
        .write_in_branch(
            2,
            "/work/store/src/cart.rs",
            "pub fn discount(c: u64) -> u64 { (c * 90) / 100 }",
            125,
        )
        .unwrap();
    assert_eq!(
        graph.merge_worker_branch(2, 126),
        Err(MultiAgentError::StaleReviewContentDrift)
    );

    graph
        .add_child_task(
            child_params(
                4,
                1,
                AgentRole::ReadOnlyReviewer,
                "cart-rev2",
                "/work/store/src",
                ActionMask::READ,
                vec![9001],
                800,
            ),
            127,
        )
        .unwrap();
    graph
        .record_tested_revision(2, "cargo-test-cart-green-2")
        .unwrap();
    graph
        .submit_review(4, 2, true, "fresh approval", 130)
        .unwrap();
    let merge = graph.merge_worker_branch(2, 131).unwrap();
    assert_eq!(
        merge.merged_paths,
        vec![String::from("/work/store/src/cart.rs")]
    );
    assert!(
        merge
            .preserved_human_edits
            .contains(&String::from("/work/store/README.md"))
    );
    assert_eq!(
        graph.live_workspace.get("/work/store/README.md").unwrap(),
        "# Store\nHuman release note"
    );

    // 4. Local provider outage -> graceful pause with 0 outbound bytes & 0 silent cloud failover!
    router.set_provider_health("local-coder", false).unwrap();
    assert_eq!(
        router.dispatch(&req, 140),
        Err(AiRouterError::SilentCloudFailoverForbidden)
    );
    assert_eq!(
        (
            router.metrics.outbound_requests,
            router.metrics.outbound_bytes
        ),
        (0, 0)
    );
    assert!(router.verify_zero_credentials_in_audit());

    // 5. Reboot recovery leaves remaining active Planner `Suspended` with `revived_grants == 0`.
    let (rebooted, rep) = restore_graph_after_reboot(&serialize_task_graph(&graph)).unwrap();
    assert_eq!(rep.revived_grants, 0);
    assert_eq!(rebooted.nodes.get(&1).unwrap().state, TaskState::Suspended);
    assert_eq!(rebooted.nodes.get(&2).unwrap().state, TaskState::Completed);
    assert_eq!(
        rebooted
            .live_workspace
            .get("/work/store/README.md")
            .unwrap(),
        "# Store\nHuman release note"
    );
}
