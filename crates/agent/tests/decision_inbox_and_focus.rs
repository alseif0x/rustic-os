// SPDX-License-Identifier: Apache-2.0
//! Comprehensive offline tests for Wave 3 / M127 Part 1:
//! `#295` Unified N-Way Decision Inbox, `#259` Timed Focus Interruption Budgeting,
//! and `#318` Upfront Plan-Question Extraction (100% deterministic, AI disabled).

use std::collections::{BTreeMap, BTreeSet};

use rustic_agent::continuum_privacy::CallerAuthView;
use rustic_agent::living_objects::{
    ContentType, EffectClass, ExecutionLocation, LivingActionGrant, LivingObjectRegistry,
    ObjectHandlerDesc,
};
use rustic_agent::{
    ATTENTION_ROUTER_SCHEMA, ActionEffectKind, ActionNode, AgentKind, AgentPolicy,
    AllowedResponder, AttentionError, AttentionItem, AttentionPriority, AttentionRouter,
    BranchStatus, BranchWorkScheduler, BypassReason, CancelBehavior, ComparisonScenario,
    DECISION_INBOX_SCHEMA, DEFAULT_FOCUS_DURATION_TICKS, DecisionChoice, DecisionError,
    DecisionInbox, DecisionRiskLevel, DecisionRoute, DecisionState, DeliveryDisposition, DraftPin,
    FocusMode, FocusProjectProfile, FocusStartOptions, GoalConstraints, IntentGoal,
    LiveDecisionCheck, LocalityPolicy, NewDecisionRequestParams, PlanQuestionContext,
    PlanQuestionFixtures, PolicyRule, PolicyScope, QuestionTiming, ResolveDecisionInput,
    ResponderKind, RevalidationStatus, StructuredGoalForm, compare_focus_vs_immediate,
    extract_upfront_questions, extract_upfront_questions_from_fixture, parse_inbox, plan_goal,
    serialize_inbox, verify_answers_against_draft,
};
use rustic_crypto::sha256;
use rustic_rbus::{ActionMask, ConfirmationPolicy, SubjectId};

const ORIGIN_AGENT: SubjectId = SubjectId::new(1, 55);
const ALICE: SubjectId = SubjectId::new(1, 101);
const BOB: SubjectId = SubjectId::new(1, 102);
const AGENT_ADVISOR: SubjectId = SubjectId::new(1, 77);

fn s(raw: &str) -> String {
    String::from(raw)
}

fn choice(id: &str, label: &str, cons: &str, rec: bool, human: bool) -> DecisionChoice {
    DecisionChoice {
        choice_id: s(id),
        label: s(label),
        consequences: s(cons),
        is_recommended: rec,
        requires_human_only: human,
    }
}

fn human(principal: &str, subject: SubjectId, hw: bool) -> ResponderKind {
    ResponderKind::Human {
        principal: s(principal),
        subject,
        hardware_confirmed: hw,
    }
}

fn resolve_in(
    id: u64,
    cid: &str,
    responder: ResponderKind,
    rev: &str,
    digest: [u8; 32],
    tick: u64,
) -> ResolveDecisionInput {
    ResolveDecisionInput {
        request_id: id,
        choice_id: s(cid),
        responder,
        observed_revision: s(rev),
        observed_content_digest: digest,
        comment: None,
        rely_on_recommendation_as_authority: false,
        now_tick: tick,
    }
}

fn dep_params(rev: &str, payload: &[u8], dedup: &str) -> NewDecisionRequestParams {
    NewDecisionRequestParams {
        origin_subject: ORIGIN_AGENT,
        title: s("Select dependency resolution for Cargo.lock"),
        summary: s("Choose how to resolve libfoo CVE before releasing branch"),
        choices: vec![
            choice("pin-v1", "Keep v1.4", "Defers security patch", false, true),
            choice(
                "upgrade-v2",
                "Upgrade v2.0",
                "Patches CVE-2026-0001",
                true,
                true,
            ),
            choice(
                "vendor-local",
                "Vendor offline",
                "Adds local patch",
                false,
                true,
            ),
        ],
        evidence_refs: vec![s("audit:cve-2026-0001")],
        affected_resources: vec![s("/work/app/Cargo.lock")],
        blocked_work_ids: vec![s("branch-dep-upgrade")],
        risk_level: DecisionRiskLevel::High,
        requested_route: DecisionRoute::HumanProtected,
        created_tick: 100,
        deadline_tick: 1_000,
        allowed_responders: vec![
            AllowedResponder::HumanPrincipal(s("alice")),
            AllowedResponder::HumanPrincipal(s("bob")),
        ],
        cancel_behavior: CancelBehavior::KeepDraftsSafe,
        revision_pin: s(rev),
        bound_content: payload.to_vec(),
        group_id: Some(s("grp-release-127")),
        group_title: Some(s("Release M127 dependencies")),
        mission_id: Some(12),
        dedup_key: Some(s(dedup)),
        policy_routine_scope: None,
    }
}

fn routine_item(
    id: &str,
    title: &str,
    preview: &str,
    priority: AttentionPriority,
) -> AttentionItem {
    AttentionItem {
        item_id: s(id),
        mission_id: Some(12),
        project_id: Some(s("rustic-os")),
        title: s(title),
        private_preview: s(preview),
        priority,
        created_tick: 10,
        deadline_tick: 5_000,
        dependency_ids: Vec::new(),
        dedup_key: None,
        decision_request_id: None,
        recipient: None,
        content_digest: None,
        grant_expires_tick: None,
        sender_contact: None,
        alert_class: None,
        is_critical_system_warning: false,
        is_trusted_system_prompt: false,
        is_accessibility_signal: false,
    }
}

#[test]
fn three_way_choice_executes_single_option_while_independent_tasks_continue() {
    let mut inbox = DecisionInbox::new();
    let sub = inbox
        .submit(
            dep_params("pkgset-rev-1", b"libfoo=1.4->2.0", "dep-1"),
            None,
        )
        .expect("submit 3-way");
    assert_eq!(sub.route, DecisionRoute::HumanProtected);
    let req = inbox.get(sub.request_id).unwrap();
    assert_eq!(req.schema_version, DECISION_INBOX_SCHEMA);
    assert!(!req.recommendation_grants_authority);
    assert!(
        req.choices
            .iter()
            .all(|c| !c.recommendation_grants_authority())
    );

    let mut sched = BranchWorkScheduler::new();
    sched.register_branch(
        "branch-docs",
        "Generate offline docs",
        Some(12),
        vec![],
        vec![],
    );
    sched.register_branch("branch-unit", "Run unit tests", Some(12), vec![], vec![]);
    sched.register_branch(
        "branch-dep-upgrade",
        "Apply chosen dependency",
        Some(12),
        vec![],
        vec![sub.request_id],
    );
    assert_eq!(
        sched.advance_independent_work(&[], &[], 120),
        vec!["branch-docs", "branch-unit"]
    );
    assert_eq!(sched.branches()[2].status, BranchStatus::PausedWaitingInput);

    let mut rec_try = resolve_in(
        sub.request_id,
        "upgrade-v2",
        human("alice", ALICE, true),
        "pkgset-rev-1",
        sub.content_digest,
        150,
    );
    rec_try.rely_on_recommendation_as_authority = true;
    assert_eq!(
        inbox.resolve(rec_try),
        Err(DecisionError::RecommendationCannotGrantAuthority)
    );

    let resolved = inbox
        .resolve(resolve_in(
            sub.request_id,
            "upgrade-v2",
            human("alice", ALICE, true),
            "pkgset-rev-1",
            sub.content_digest,
            160,
        ))
        .expect("human resolve");
    assert_eq!(resolved.winning_choice_id, "upgrade-v2");
    assert!(!resolved.recommendation_grants_authority);

    let exec = inbox
        .execute_resolved_choice(sub.request_id, "pkgset-rev-1", sub.content_digest)
        .expect("execute single winner");
    assert_eq!(exec.executed_choice_id, "upgrade-v2");
    assert_eq!(exec.executed_actions, 1);
    assert_eq!(exec.skipped_choice_ids, vec!["pin-v1", "vendor-local"]);
    assert_eq!(
        inbox.execute_resolved_choice(sub.request_id, "pkgset-rev-1", sub.content_digest),
        Err(DecisionError::AlreadyExecuted)
    );
    assert_eq!(
        sched.advance_independent_work(&[], &[sub.request_id], 170),
        vec!["branch-dep-upgrade"]
    );
}

#[test]
fn stale_package_set_or_content_drift_and_reviewer_race_fail_closed() {
    let mut inbox = DecisionInbox::new();
    let s1 = inbox
        .submit(dep_params("pkg-rev-1", b"lock-v1", "d1"), None)
        .unwrap();
    assert_eq!(
        inbox.resolve(resolve_in(
            s1.request_id,
            "upgrade-v2",
            human("alice", ALICE, true),
            "pkg-rev-2",
            s1.content_digest,
            200,
        )),
        Err(DecisionError::StaleRevisionOrContent)
    );
    assert_eq!(
        inbox.get(s1.request_id).unwrap().state,
        DecisionState::Invalidated
    );
    assert_eq!(inbox.get(s1.request_id).unwrap().executed_actions, 0);

    let s2 = inbox
        .submit(dep_params("pkg-rev-3", b"draft-v1", "d2"), None)
        .unwrap();
    assert_eq!(
        inbox.resolve(resolve_in(
            s2.request_id,
            "pin-v1",
            human("alice", ALICE, true),
            "pkg-rev-3",
            sha256(b"tampered-draft-v2"),
            210,
        )),
        Err(DecisionError::StaleRevisionOrContent)
    );

    let s3 = inbox
        .submit(dep_params("pkg-rev-4", b"draft-v4", "d3"), None)
        .unwrap();
    assert_eq!(
        inbox.invalidate_on_resource_drift("/work/app/Cargo.lock", "pkg-rev-5"),
        vec![s3.request_id]
    );

    let s4 = inbox
        .submit(dep_params("pkg-rev-6", b"race-payload", "d4"), None)
        .unwrap();
    let win = inbox
        .resolve(resolve_in(
            s4.request_id,
            "vendor-local",
            human("alice", ALICE, true),
            "pkg-rev-6",
            s4.content_digest,
            250,
        ))
        .expect("first reviewer wins");
    assert_eq!(win.winning_choice_id, "vendor-local");
    assert_eq!(
        inbox.resolve(resolve_in(
            s4.request_id,
            "upgrade-v2",
            human("bob", BOB, true),
            "pkg-rev-6",
            s4.content_digest,
            250,
        )),
        Err(DecisionError::AlreadyResolved {
            winning_choice_id: s("vendor-local"),
            winning_responder: s("human:alice"),
        })
    );
}

#[test]
fn self_approval_timeout_routing_grouping_cancel_and_reboot_idempotency() {
    let mut inbox = DecisionInbox::new();
    let policy = AgentPolicy {
        rules: vec![PolicyRule {
            label: s("routine-sort"),
            agent_name: Some(s("sorter")),
            kind: Some(AgentKind::InternalAssistant),
            scope: PolicyScope::Workspace(s("/work/downloads")),
            actions: ActionMask::WRITE,
            confirmation: ConfirmationPolicy::None,
            max_ttl_ms: 60_000,
        }],
    };

    let sub = inbox
        .submit(dep_params("rev-a", b"self-test", "self-1"), None)
        .unwrap();
    assert_eq!(
        inbox.resolve(resolve_in(
            sub.request_id,
            "upgrade-v2",
            human("alice", ORIGIN_AGENT, true),
            "rev-a",
            sub.content_digest,
            150,
        )),
        Err(DecisionError::SelfApprovalForbidden)
    );
    assert_eq!(
        inbox.resolve(resolve_in(
            sub.request_id,
            "upgrade-v2",
            human("alice", ALICE, false),
            "rev-a",
            sub.content_digest,
            151,
        )),
        Err(DecisionError::TrustedPromptHardwareRequired)
    );
    assert_eq!(
        inbox.resolve(resolve_in(
            sub.request_id,
            "upgrade-v2",
            ResponderKind::Agent {
                actor: s("helper"),
                subject: AGENT_ADVISOR,
                kind: AgentKind::InternalAssistant,
            },
            "rev-a",
            sub.content_digest,
            152,
        )),
        Err(DecisionError::UnauthorizedResponder)
    );

    // Dedup + grouping never merges grants.
    let dup = inbox
        .submit(dep_params("rev-a", b"self-test", "self-1"), None)
        .unwrap();
    assert!(dup.deduplicated && dup.request_id == sub.request_id);
    assert!(inbox.groups()["grp-release-127"].grouped_never_merges_grants);
    assert_eq!(
        inbox.attempt_bulk_approve_group(
            "grp-release-127",
            "upgrade-v2",
            &human("alice", ALICE, true)
        ),
        Err(DecisionError::BulkGrantMergeForbidden)
    );

    // PolicyRoutine vs HumanProtected fallback, defer, escalate, downgrade refusal, timeout.
    let routine = NewDecisionRequestParams {
        origin_subject: ORIGIN_AGENT,
        title: s("Sort downloads"),
        summary: s("Move 4 PDFs inside /work/downloads"),
        choices: vec![
            choice("by-date", "By date", "Groups by YYYY", true, false),
            choice("by-type", "By type", "Groups by MIME", false, false),
        ],
        evidence_refs: vec![],
        affected_resources: vec![s("/work/downloads/a.pdf")],
        blocked_work_ids: vec![],
        risk_level: DecisionRiskLevel::Low,
        requested_route: DecisionRoute::PolicyRoutine,
        created_tick: 100,
        deadline_tick: 500,
        allowed_responders: vec![AllowedResponder::PolicyRule(s("routine-sort"))],
        cancel_behavior: CancelBehavior::FailClosedZeroAction,
        revision_pin: s("dl-rev-1"),
        bound_content: b"4 files".to_vec(),
        group_id: None,
        group_title: None,
        mission_id: None,
        dedup_key: Some(s("routine-1")),
        policy_routine_scope: Some((
            s("sorter"),
            AgentKind::InternalAssistant,
            PolicyScope::Workspace(s("/work/downloads/a.pdf")),
            ActionMask::WRITE,
        )),
    };
    let r_sub = inbox.submit(routine.clone(), Some(&policy)).unwrap();
    assert_eq!(r_sub.route, DecisionRoute::PolicyRoutine);

    let mut no_pol = routine;
    no_pol.dedup_key = Some(s("routine-2"));
    no_pol.revision_pin = s("dl-rev-2");
    let upgraded = inbox.submit(no_pol, None).unwrap();
    assert_eq!(upgraded.route, DecisionRoute::HumanProtected);

    inbox.defer(r_sub.request_id, 200, 120).unwrap();
    assert_eq!(inbox.tick(200), (1, 0));
    assert_eq!(
        inbox.escalate(
            r_sub.request_id,
            DecisionRoute::HumanProtected,
            "external link",
            210
        ),
        Ok(DecisionRoute::HumanProtected)
    );
    assert_eq!(
        inbox.escalate(
            r_sub.request_id,
            DecisionRoute::AgentAdvice,
            "downgrade",
            215
        ),
        Err(DecisionError::RouteDowngradeForbidden)
    );
    assert_eq!(
        inbox.resolve(resolve_in(
            r_sub.request_id,
            "by-date",
            human("alice", ALICE, true),
            "dl-rev-1",
            r_sub.content_digest,
            500,
        )),
        Err(DecisionError::TimeoutNeverGrantsAccess)
    );
    assert_eq!(inbox.get(r_sub.request_id).unwrap().executed_actions, 0);

    // Cancel + serialize/parse + reboot reconciliation -> delivery_count == 1, 0 revived authority.
    let cancel = inbox
        .cancel(sub.request_id, ORIGIN_AGENT, false, "user cancelled", 250)
        .unwrap();
    assert_eq!(cancel.executed_actions, 0);
    let d1 = inbox.deliver_terminal_result(sub.request_id).unwrap();
    assert!(d1.was_first_delivery && d1.delivery_count == 1);

    let mut restored = parse_inbox(&serialize_inbox(&inbox)).expect("round-trip inbox");
    let reboot = restored.reconcile_after_reboot(2, 260);
    assert_eq!(reboot.revived_authority_count, 0);
    assert!(restored.requests().iter().all(|r| !r.authority_live));
    assert_eq!(
        restored.resolve(resolve_in(
            upgraded.request_id,
            "by-date",
            human("alice", ALICE, true),
            "dl-rev-2",
            upgraded.content_digest,
            265,
        )),
        Err(DecisionError::AuthorityNotLiveAfterReboot)
    );
    let d2 = restored.deliver_terminal_result(sub.request_id).unwrap();
    assert!(
        !d2.was_first_delivery && d2.delivery_count == 1 && d2.state == DecisionState::Cancelled
    );
}

#[test]
fn timed_25min_focus_session_urgent_bypass_independent_work_and_revalidated_handoff() {
    let mut router = AttentionRouter::new();
    let mut profile = FocusProjectProfile::new("rustic-os", FocusMode::Focus).unwrap();
    profile.urgent_contacts.push(s("oncall@ops.local"));
    profile.user_alert_classes.push(s("ci-security"));
    router.register_project_profile(profile).unwrap();

    let mut bad = FocusProjectProfile::new("bad", FocusMode::Meeting).unwrap();
    bad.suppress_critical_or_trusted = true;
    assert_eq!(
        router.register_project_profile(bad),
        Err(AttentionError::CriticalBypassCannotBeDisabled)
    );

    let session = router
        .start_focus(
            FocusMode::Focus,
            1_000,
            DEFAULT_FOCUS_DURATION_TICKS,
            FocusStartOptions {
                wall_clock_start_secs: 1_700_000_000,
                project_id: Some("rustic-os"),
                ..FocusStartOptions::default()
            },
        )
        .unwrap();
    assert_eq!(session.schema_version, ATTENTION_ROUTER_SCHEMA);
    assert!(!session.model_notification_exposure_allowed);
    assert_eq!(
        router.export_notifications_for_model(),
        Err(AttentionError::ModelNotificationExposureForbidden)
    );

    router
        .scheduler_mut()
        .register_branch("branch-lint", "Offline lint", Some(12), vec![], vec![]);
    router
        .scheduler_mut()
        .register_branch("branch-send", "Send email", Some(12), vec![], vec![99]);
    assert_eq!(
        router
            .scheduler_mut()
            .advance_independent_work(&[], &[], 1_200),
        vec!["branch-lint"]
    );

    let mut q1 = routine_item(
        "q-draft",
        "Approve partner email",
        "PRIVATE_DRAFT",
        AttentionPriority::High,
    );
    q1.decision_request_id = Some(99);
    q1.recipient = Some(s("partner@example.org"));
    q1.content_digest = Some(sha256(b"draft-v1"));
    q1.grant_expires_tick = Some(200_000);
    assert_eq!(
        router.route_item(q1, 1_500),
        DeliveryDisposition::QueuedForHandoff
    );

    let mut q2 = routine_item(
        "q-style",
        "Changelog grouping",
        "Preview",
        AttentionPriority::Normal,
    );
    q2.dedup_key = Some(s("changelog-style"));
    assert_eq!(
        router.route_item(q2.clone(), 1_600),
        DeliveryDisposition::QueuedForHandoff
    );
    assert_eq!(
        router.route_item(q2, 1_700),
        DeliveryDisposition::Deduplicated
    );

    // Critical warning, ADR-0007 prompt, a11y, urgent contact, and alert class bypass immediately.
    let mut crit = routine_item(
        "a-disk",
        "SMART warning",
        "Backup",
        AttentionPriority::Urgent,
    );
    crit.is_critical_system_warning = true;
    let mut tp = routine_item(
        "a-tp",
        "ADR-0007 prompt",
        "Hardware confirm",
        AttentionPriority::Urgent,
    );
    tp.is_trusted_system_prompt = true;
    let mut a11y = routine_item(
        "a-a11y",
        "Screen reader cue",
        "Battery 5%",
        AttentionPriority::Urgent,
    );
    a11y.is_accessibility_signal = true;
    let mut uc = routine_item("a-uc", "Oncall page", "Alert", AttentionPriority::High);
    uc.sender_contact = Some(s("oncall@ops.local"));
    let mut cls = routine_item("a-cls", "CVE alert", "Matched", AttentionPriority::High);
    cls.alert_class = Some(s("ci-security"));

    assert_eq!(
        router.route_item(crit, 2_000),
        DeliveryDisposition::DeliveredImmediately {
            bypass: Some(BypassReason::CriticalSystemWarning)
        }
    );
    assert_eq!(
        router.route_item(tp, 2_100),
        DeliveryDisposition::DeliveredImmediately {
            bypass: Some(BypassReason::TrustedSystemPrompt)
        }
    );
    assert_eq!(
        router.route_item(a11y, 2_200),
        DeliveryDisposition::DeliveredImmediately {
            bypass: Some(BypassReason::AccessibilitySignal)
        }
    );
    assert_eq!(
        router.route_item(uc, 2_300),
        DeliveryDisposition::DeliveredImmediately {
            bypass: Some(BypassReason::UrgentContact)
        }
    );
    assert_eq!(
        router.route_item(cls, 2_400),
        DeliveryDisposition::DeliveredImmediately {
            bypass: Some(BypassReason::UserAlertClass)
        }
    );

    let mut live = BTreeMap::new();
    live.insert(
        s("q-draft"),
        LiveDecisionCheck {
            current_content_digest: Some(sha256(b"draft-edited-during-focus")),
            current_recipient: Some(s("partner@example.org")),
            grant_live: true,
        },
    );
    router.record_unverified_item("branch-send external delivery not verified");
    let handoff = router
        .tick_and_maybe_finish(1_000 + DEFAULT_FOCUS_DURATION_TICKS, &live)
        .expect("focus expiry handoff");
    assert!(!handoff.automatic_consent_granted);
    assert_eq!(handoff.immediate_bypass_count, 5);
    assert_eq!(handoff.batched_routine_count, 2);
    assert_eq!(handoff.deduplicated_notice_count, 1);
    assert_eq!(handoff.completed_work.len(), 1);
    assert_eq!(handoff.blocked_steps.len(), 1);
    let d = handoff
        .pending_decisions
        .iter()
        .find(|d| d.item_id == "q-draft")
        .unwrap();
    assert_eq!(d.revalidation, RevalidationStatus::StaleContentDigest);
    assert!(d.requires_individual_approval);
}

#[test]
fn upfront_plan_questions_four_upfront_one_surprise_two_independent_and_draft_drift() {
    let draft_v1 = b"Subject: Q4 Update\nBody: All 200 photos staged locally.\n";
    let pin = DraftPin::from_bytes("draft-mail-1", "rev-1", draft_v1);

    // Verify ExecutionPlan integration via plan_goal (offline, inference=false).
    let mut reg = LivingObjectRegistry::with_builtin_handlers();
    reg.register_handler(ObjectHandlerDesc {
        handler_id: s("mail.send.external"),
        package_id: s("pkg.mail"),
        package_version: s("1.0.0"),
        publisher_id: s("first-party"),
        schema_version: 1,
        action_id: s("send_draft"),
        label: s("Send staged email draft"),
        supported_types: vec![ContentType::Markdown],
        min_selection: 1,
        max_selection: 16,
        max_bytes: 1024 * 1024,
        required_actions: ActionMask::READ | ActionMask::WRITE,
        required_scopes: vec![],
        effect_class: EffectClass::LocalWrite,
        execution_location: ExecutionLocation::LocalDeterministic,
        confirmation_required: true,
        preview_template: s("Send draft preview"),
    })
    .expect("register handler");
    let goal = IntentGoal::from_structured_form(StructuredGoalForm {
        goal_id: s("goal-send-report"),
        title: s("Prepare and send Q4 report"),
        input_artifact_type: s("workspace/document"),
        target_artifact_type: s("mail/sent"),
        input_paths: vec![s("/work/report.md")],
        input_revisions: vec![(s("/work/report.md"), s("rev-0"))],
        output_branch_scope: s("/missions/4/work"),
        locality: LocalityPolicy::RemoteAllowed,
        inference_enabled: false,
        constraints: GoalConstraints::default(),
        preferred_route_id: None,
        allow_external_send: true,
        confirmed_by_human: true,
    });
    let nodes = vec![ActionNode {
        node_id: s("send-node"),
        handler_id: s("mail.send.external"),
        action_id: s("send_draft"),
        label: s("Send report to partner"),
        consumes_artifact: s("workspace/document"),
        produces_artifact: s("mail/sent"),
        depends_on: vec![],
        required_actions: ActionMask::READ | ActionMask::WRITE,
        required_scopes: vec![],
        effect_class: EffectClass::LocalWrite,
        effect_kind: ActionEffectKind::ExternalSend,
        execution_location: ExecutionLocation::LocalDeterministic,
        requires_network: false,
        requires_inference: false,
        estimated_memory_bytes: 1024,
        estimated_cost_minor: 0,
        estimated_duration_ms: 50,
        estimated_output_bytes: 512,
        achieved_quality_pct: Some(100),
        rollback_limit: s("external send irreversible"),
        confirmation_required: true,
        route_tag: None,
    }];
    let scopes = vec![s("/work/report.md"), s("/missions/4/work")];
    let grant = LivingActionGrant {
        caller: CallerAuthView::scoped("planner", scopes),
        granted_actions: ActionMask::READ | ActionMask::WRITE,
        remote_enrichment_authorized: false,
        revoked_scopes: BTreeSet::new(),
    };
    let exec_plan = plan_goal(&goal, &reg, &nodes, &grant).unwrap();
    let from_plan = extract_upfront_questions(&exec_plan, &PlanQuestionContext::default());
    assert_eq!(from_plan.upfront_questions.len(), 1);
    assert_eq!(from_plan.deferred_exact_consent_questions.len(), 1);
    assert_eq!(
        from_plan.deferred_exact_consent_questions[0].timing,
        QuestionTiming::RequiresExactContentLater
    );

    // 4 predictable upfront questions + 1 consent boundary + 1 mid-run surprise + 2 independent branches.
    let fixture = PlanQuestionFixtures {
        plan_id: s("plan-m127-release"),
        plan_digest: sha256(b"plan-m127-release"),
        context: PlanQuestionContext {
            missing_inputs: vec![
                (s("recipient"), s("Partner alias?"), vec![s("branch-email")]),
                (s("tag"), s("Release tag?"), vec![s("branch-email")]),
            ],
            ambiguous_targets: vec![(
                s("format"),
                s("Markdown or PDF?"),
                vec![s("markdown"), s("pdf")],
                vec![s("branch-email")],
            )],
            dependency_choices: vec![(
                s("order"),
                s("Changelog before or after?"),
                vec![s("before"), s("after")],
                vec![s("branch-email")],
            )],
            draft_pins: vec![pin.clone()],
            explicit_consent_boundaries: vec![(
                s("send-mail"),
                s("Confirm exact final body & recipients"),
                Some(s("draft-mail-1")),
                vec![s("branch-email")],
            )],
        },
    };
    let mut qplan = extract_upfront_questions_from_fixture(&fixture);
    assert_eq!(qplan.upfront_questions.len(), 4);
    assert_eq!(
        qplan.record_upfront_answer("exact-consent-send-mail", "approve_all", 10),
        Err(AttentionError::BlanketFutureApprovalForbidden {
            question_id: s("exact-consent-send-mail"),
        })
    );

    let qids: Vec<String> = qplan
        .upfront_questions
        .iter()
        .map(|q| q.question_id.clone())
        .collect();
    for qid in &qids {
        qplan.record_upfront_answer(qid, "confirmed", 20).unwrap();
    }
    let surprise = qplan.add_mid_run_surprise(
        "surprise-bounce",
        "Primary relay bounce policy warning",
        vec![s("branch-email")],
        false,
        Some(pin),
    );
    let mut sched = BranchWorkScheduler::new();
    sched.register_branch(
        "branch-email",
        "Prepare email",
        Some(4),
        qids.clone(),
        vec![],
    );
    sched.register_branch("branch-indep-1", "Build archive", Some(4), vec![], vec![]);
    sched.register_branch(
        "branch-indep-2",
        "Verify checksums",
        Some(4),
        vec![],
        vec![],
    );
    sched.attach_surprise_blocker(&surprise.dependent_branch_ids, &surprise.question_id);

    assert_eq!(
        sched.advance_independent_work(&qids, &[], 50),
        vec!["branch-indep-1", "branch-indep-2"]
    );
    assert_eq!(sched.branches()[0].status, BranchStatus::PausedWaitingInput);

    // Editing draft after planning invalidates prior answers.
    let edited = b"Subject: Q4 Update\nBody: EDITED SECRET ATTACHMENT.\n";
    let answers: Vec<_> = qplan.answers.values().cloned().collect();
    assert!(matches!(
        verify_answers_against_draft(&answers, "draft-mail-1", "rev-2", edited),
        Err(AttentionError::DraftChangedAfterPlanning { .. })
    ));
    assert!(matches!(
        qplan.revalidate_draft("draft-mail-1", "rev-2", edited),
        Err(AttentionError::DraftChangedAfterPlanning { .. })
    ));
    assert!(
        qplan
            .answers
            .values()
            .all(|a| a.invalidated_by_draft_change)
    );
}

#[test]
fn sleep_reboot_clock_jump_lock_privacy_bounded_overflow_and_offline_benchmark() {
    let mut router = AttentionRouter::new().with_queue_capacity(3).unwrap();
    router
        .start_focus(FocusMode::Meeting, 100, 1_000, FocusStartOptions::default())
        .unwrap();
    for i in 0..5u64 {
        let prio = if i == 0 {
            AttentionPriority::High
        } else {
            AttentionPriority::Low
        };
        let item = routine_item(
            &format!("notice-{i}"),
            &format!("Routine {i}"),
            &format!("TOP_SECRET_PREVIEW_{i}"),
            prio,
        );
        assert_eq!(
            router.route_item(item, 110 + i),
            DeliveryDisposition::QueuedForHandoff
        );
    }
    assert_eq!(router.queued_entries().len(), 3);
    assert_eq!(router.summarized_overflow_count(), 2);

    router.on_lock();
    assert!(router.preview_cleared_on_lock());
    assert!(
        router
            .queued_entries()
            .iter()
            .all(|e| e.item.private_preview.is_empty())
    );

    router.on_sleep(200);
    assert!(
        router
            .on_clock_jump(200, 500, 7_200, &BTreeMap::new())
            .is_none()
    );
    let exp = router
        .on_clock_jump(500, 1_500, 0, &BTreeMap::new())
        .unwrap();
    assert_eq!(exp.summarized_overflow_count, 2);
    assert!(!exp.automatic_consent_granted);

    for mode in [
        FocusMode::Available,
        FocusMode::Focus,
        FocusMode::Meeting,
        FocusMode::Rest,
        FocusMode::Overnight,
    ] {
        let dur = if mode.batches_routine() { 500 } else { 0 };
        router
            .start_focus(mode, 2_000, dur, FocusStartOptions::default())
            .unwrap();
        let mut tp = routine_item("tp", "Trusted prompt", "confirm", AttentionPriority::Urgent);
        tp.is_trusted_system_prompt = true;
        assert_eq!(
            router.route_item(tp, 2_010),
            DeliveryDisposition::DeliveredImmediately {
                bypass: Some(BypassReason::TrustedSystemPrompt)
            }
        );
    }
    assert!(
        router
            .end_focus_early(2_050, "ended early", &BTreeMap::new())
            .ended_early
    );

    router
        .start_focus(
            FocusMode::Overnight,
            3_000,
            10_000,
            FocusStartOptions::default(),
        )
        .unwrap();
    let reboot = router.on_reboot(2, 3_100, &BTreeMap::new());
    assert!(!reboot.automatic_consent_granted);
    assert!(
        reboot
            .lifecycle_notes
            .iter()
            .any(|n| n.contains("0 revived authority"))
    );

    let mut bench_items = Vec::new();
    for i in 0..6 {
        let mut r = routine_item(
            &format!("r-{i}"),
            &format!("Routine {i}"),
            "p",
            AttentionPriority::Normal,
        );
        if i >= 4 {
            r.dedup_key = Some(s("repeated-status"));
        }
        bench_items.push(r);
    }
    let mut crit = routine_item("crit", "Disk full", "critical", AttentionPriority::Urgent);
    crit.is_critical_system_warning = true;
    bench_items.push(crit);

    let report = compare_focus_vs_immediate(&ComparisonScenario {
        focus_mode: FocusMode::Focus,
        focus_duration_ticks: DEFAULT_FOCUS_DURATION_TICKS,
        items: bench_items,
        independent_branch_count: 3,
        dependent_branch_count: 1,
        urgent_contacts: vec![],
        user_alert_classes: vec![],
        per_interruption_context_switch_ticks: 600,
    });
    assert!(report.offline_ai_disabled);
    assert_eq!(report.focus.missed_urgent_alerts, 0);
    assert_eq!(report.focus.decision_errors, 0);
    assert_eq!(report.focus.unnecessary_questions, 0);
    assert!(report.focus.interruption_count < report.immediate.interruption_count);
    assert!(report.focus.blocked_time_ticks < report.immediate.blocked_time_ticks);
}
