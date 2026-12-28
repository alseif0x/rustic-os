// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#311` Autonomy Profiles / Policy Presets.
//!
//! Covers all `#311` acceptance scenarios:
//! (a) Same file operation on branch (`/missions/7/work/main.rs`) vs original (`/work/main.rs`),
//!     forbidden original deletion, exact-content approval for external sends, automatic
//!     download sorting and draft creation.
//! (b) Provider/tool/skill changes, parent grant expiration, and switching to `Manual` mode
//!     while jobs are queued -> ZERO stale dispatch and immediate cancellation/invalidation.
//! (c) Favorable scoped recommendation with sample size + uncertainty note, explicit decline,
//!     serialization + reboot reload -> ZERO privilege change and remembered decline.
//! (d) Overlapping Global / Org / Mission / ParentGrant / Preset / ManualOverride layers ->
//!     exact winning source cited and strict `Deny` default for unresolved authority.
//! (e) Strict `ADR-0002` compilation round-tripping through `render_policy` / `parse_policy`
//!     with zero coarse tier keywords and fail-closed rejection of tiers, unbounded TTLs,
//!     wildcards, `/vault`, and confirmation bypasses.

use rustic_agent::autonomy_presets::{
    AUTONOMY_PRESET_SCHEMA_VERSION, AUTONOMY_STATE_SCHEMA_VERSION, AutonomyRule, AutonomyState,
    DecisionContext, DecisionSource, DecisionVerdict, EffectKind, JobCancelReason,
    OperationRequest, OperationTarget, OutcomeSample, PolicyLayerEntry, PresetError, QueuedJob,
    QueuedJobState, RecommendationRequest, RuleConfirmation, RuleDiffKind, SupplyChainComponent,
    SupplyChainFingerprint, TargetKind, compile_preset_to_policy, detect_supply_chain_changes,
    evaluate_file_operation, extract_branch_logical_path, generate_recommendation,
    is_branch_target, parse_autonomy_state, preview_preset, resolve_effective_decision,
    serialize_autonomy_state, starter_branch_coding_preset, starter_daily_workspace_preset,
};
use rustic_agent::policy::{PolicyScope, parse_policy, render_policy};
use rustic_agent::session::{AgentKind, MAX_AGENT_TTL, ms_to_ticks};
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy};

fn baseline_fingerprint() -> SupplyChainFingerprint {
    SupplyChainFingerprint {
        provider_id: String::from("local-q8"),
        provider_version: String::from("1.0.0"),
        tool_digest: String::from("sha256:tools-v1"),
        skill_digest: String::from("sha256:skills-v1"),
    }
}

fn make_queued_job(
    job_id: u64,
    preset_id: &str,
    parent_grant_id: Option<u64>,
    fp: &SupplyChainFingerprint,
    path: &str,
    effect_kind: EffectKind,
    queued_tick: u64,
) -> QueuedJob {
    QueuedJob {
        job_id,
        preset_id: String::from(preset_id),
        parent_grant_id,
        fingerprint: fp.clone(),
        request: OperationRequest {
            actor: String::from("assistant"),
            actor_kind: AgentKind::InternalAssistant,
            target: OperationTarget::Path(String::from(path)),
            action: ActionMask::WRITE,
            destination: None,
            effect_kind,
            now_tick: queued_tick,
        },
        queued_tick,
        state: QueuedJobState::Queued,
    }
}

#[test]
fn scenario_a_branch_vs_original_download_sort_drafts_sends_and_forbidden_delete() {
    let preset = starter_daily_workspace_preset(100);
    let ctx = DecisionContext {
        mode: AutonomyMode::Delegated,
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };

    // Branch path helpers distinguish canonical mission branches from originals and /vault.
    assert!(is_branch_target("/missions/7/work/main.rs"));
    assert_eq!(
        extract_branch_logical_path("/missions/7/work/main.rs"),
        Some((7, String::from("/work/main.rs")))
    );
    assert!(!is_branch_target("/work/main.rs"));
    assert!(!is_branch_target("/missions/0/work/main.rs"));
    assert!(!is_branch_target("/missions/07/work/main.rs"));
    assert!(!is_branch_target("/missions/7/vault/secret.key"));

    // 1. Same file edit operation on branch vs original:
    let on_branch = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/missions/7/work/main.rs",
        ActionMask::WRITE,
        EffectKind::BranchCodeEdit,
        200,
    );
    assert_eq!(on_branch.verdict, DecisionVerdict::AllowAuto);
    assert_eq!(on_branch.source, DecisionSource::AutonomyPreset);
    assert_eq!(
        on_branch.matched_rule_id.as_deref(),
        Some("branch-code-edits")
    );

    let on_original = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/work/main.rs",
        ActionMask::WRITE,
        EffectKind::BranchCodeEdit,
        200,
    );
    assert_eq!(on_original.verdict, DecisionVerdict::Deny);
    assert_eq!(on_original.source, DecisionSource::AutonomyPreset);
    assert!(on_original.reason.contains("branch targets"));

    // 2. Original-file deletion is explicitly forbidden.
    let delete_original = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/work/main.rs",
        ActionMask::DELETE,
        EffectKind::OriginalDelete,
        200,
    );
    assert_eq!(delete_original.verdict, DecisionVerdict::Deny);
    assert_eq!(delete_original.source, DecisionSource::AutonomyPreset);
    assert_eq!(
        delete_original.matched_rule_id.as_deref(),
        Some("forbid-original-delete")
    );

    // 3. Download sorting (/work/downloads) and draft creation (/work/drafts) allowed automatically.
    let download_sort = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/work/downloads/report.pdf",
        ActionMask::WRITE,
        EffectKind::DownloadSort,
        200,
    );
    assert_eq!(download_sort.verdict, DecisionVerdict::AllowAuto);
    assert_eq!(
        download_sort.matched_rule_id.as_deref(),
        Some("download-sort")
    );

    let draft_create = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/work/drafts/reply.md",
        ActionMask::CREATE,
        EffectKind::DraftCreate,
        200,
    );
    assert_eq!(draft_create.verdict, DecisionVerdict::AllowAuto);
    assert_eq!(
        draft_create.matched_rule_id.as_deref(),
        Some("draft-create")
    );

    // 4. External send requires exact human approval for authorized destination,
    //    and defaults to Deny for unauthorized destinations.
    let allowed_send = resolve_effective_decision(
        &ctx,
        &OperationRequest {
            actor: String::from("assistant"),
            actor_kind: AgentKind::InternalAssistant,
            target: OperationTarget::Service(String::from("net")),
            action: ActionMask::WRITE,
            destination: Some(String::from("mail.example.org")),
            effect_kind: EffectKind::ExternalSend,
            now_tick: 200,
        },
    );
    assert_eq!(allowed_send.verdict, DecisionVerdict::RequireExactApproval);
    assert_eq!(allowed_send.source, DecisionSource::AutonomyPreset);
    assert_eq!(
        allowed_send.matched_rule_id.as_deref(),
        Some("external-send-exact")
    );

    let unapproved_send = resolve_effective_decision(
        &ctx,
        &OperationRequest {
            actor: String::from("assistant"),
            actor_kind: AgentKind::InternalAssistant,
            target: OperationTarget::Service(String::from("net")),
            action: ActionMask::WRITE,
            destination: Some(String::from("exfil.invalid")),
            effect_kind: EffectKind::ExternalSend,
            now_tick: 200,
        },
    );
    assert_eq!(unapproved_send.verdict, DecisionVerdict::Deny);
    assert_eq!(unapproved_send.source, DecisionSource::DefaultDeny);

    // 5. /vault is unconditionally denied even via branch path.
    let vault_direct = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/vault/keys.bin",
        ActionMask::READ,
        EffectKind::Custom,
        200,
    );
    assert_eq!(vault_direct.verdict, DecisionVerdict::Deny);
    assert_eq!(vault_direct.source, DecisionSource::GlobalPolicy);

    let vault_via_branch = evaluate_file_operation(
        &ctx,
        "assistant",
        AgentKind::InternalAssistant,
        "/missions/7/vault/keys.bin",
        ActionMask::READ,
        EffectKind::BranchCodeEdit,
        200,
    );
    assert_eq!(vault_via_branch.verdict, DecisionVerdict::Deny);
    assert_eq!(vault_via_branch.source, DecisionSource::GlobalPolicy);
}

#[test]
fn scenario_b_provider_change_parent_grant_expiry_and_manual_mode_zero_stale_dispatch() {
    let fp_v1 = baseline_fingerprint();
    let mut state = AutonomyState::new_with_defaults(100, fp_v1.clone());
    state.enable_delegated_mode(100).unwrap();
    let preset_id = state.active_preset_id.clone().unwrap();

    // Enqueue 3 jobs under initial provider + live parent grants (42, 43, 44).
    state
        .queue
        .enqueue(make_queued_job(
            1,
            &preset_id,
            Some(42),
            &fp_v1,
            "/work/downloads/a.pdf",
            EffectKind::DownloadSort,
            110,
        ))
        .unwrap();
    state
        .queue
        .enqueue(make_queued_job(
            2,
            &preset_id,
            Some(43),
            &fp_v1,
            "/missions/7/work/lib.rs",
            EffectKind::BranchCodeEdit,
            115,
        ))
        .unwrap();
    assert_eq!(state.queue.pending_count(), 2);

    // 1. Provider changes while jobs 1 and 2 are queued -> immediate invalidation, ZERO dispatch.
    let (sc_report, affected) = state.on_provider_changed("cloud-provider", "2.0.0");
    assert!(sc_report.changed);
    assert!(sc_report.requires_re_review);
    assert_eq!(sc_report.changes.len(), 1);
    assert_eq!(
        sc_report.changes[0].component,
        SupplyChainComponent::Provider
    );
    assert_eq!(affected, vec![1, 2]);
    assert_eq!(
        state.queue.get(1).unwrap().state,
        QueuedJobState::BlockedRequiresReview(JobCancelReason::ProviderChanged)
    );
    assert_eq!(
        state.queue.get(2).unwrap().state,
        QueuedJobState::BlockedRequiresReview(JobCancelReason::ProviderChanged)
    );
    assert_eq!(state.queue.pending_count(), 0);

    // Attempting to dispatch after provider change dispatches NOTHING.
    {
        let active = state.active_preset().cloned().unwrap();
        let ctx = DecisionContext {
            mode: state.mode,
            active_preset: Some(&active),
            ..DecisionContext::default()
        };
        assert_eq!(
            state.queue.dispatch_next(&ctx, &state.fingerprint, 120),
            None
        );
        assert_eq!(state.queue.dispatched_count(), 0);
    }

    // 2. Enqueue new jobs (3 & 4) under updated provider; expire parent grant 42 -> cancels job 3.
    let fp_v2 = state.fingerprint.clone();
    state
        .queue
        .enqueue(make_queued_job(
            3,
            &preset_id,
            Some(42),
            &fp_v2,
            "/work/downloads/b.pdf",
            EffectKind::DownloadSort,
            130,
        ))
        .unwrap();
    state
        .queue
        .enqueue(make_queued_job(
            4,
            &preset_id,
            Some(99),
            &fp_v2,
            "/work/downloads/c.pdf",
            EffectKind::DownloadSort,
            131,
        ))
        .unwrap();

    let grant_cancelled = state.on_parent_grant_expired(42);
    assert_eq!(grant_cancelled, vec![3]);
    assert_eq!(
        state.queue.get(3).unwrap().state,
        QueuedJobState::Cancelled(JobCancelReason::ParentGrantExpired)
    );
    assert_eq!(state.queue.get(4).unwrap().state, QueuedJobState::Queued);

    // 3. Switch to Manual mode while job 4 is still queued -> cancels job 4 immediately.
    let manual_cancelled = state.switch_to_manual_mode();
    assert_eq!(state.mode, AutonomyMode::Manual);
    assert_eq!(manual_cancelled, vec![4]);
    assert_eq!(
        state.queue.get(4).unwrap().state,
        QueuedJobState::Cancelled(JobCancelReason::SwitchedToManualMode)
    );

    // Even if a job somehow remained queued, dispatch_next enforces Manual mode -> ZERO dispatch.
    state
        .queue
        .enqueue(make_queued_job(
            5,
            &preset_id,
            Some(99),
            &fp_v2,
            "/work/downloads/d.pdf",
            EffectKind::DownloadSort,
            140,
        ))
        .unwrap();
    let active = state.active_preset().cloned().unwrap();
    let manual_ctx = DecisionContext {
        mode: state.mode,
        active_preset: Some(&active),
        ..DecisionContext::default()
    };
    assert_eq!(
        state
            .queue
            .dispatch_next(&manual_ctx, &state.fingerprint, 150),
        None
    );
    assert_eq!(
        state.queue.get(5).unwrap().state,
        QueuedJobState::Cancelled(JobCancelReason::SwitchedToManualMode)
    );
    assert_eq!(state.queue.dispatched_count(), 0);

    // Positive control: a fresh job under matching provider + Delegated mode + live grant dispatches.
    state.enable_delegated_mode(160).unwrap();
    state
        .queue
        .enqueue(make_queued_job(
            6,
            &preset_id,
            Some(99),
            &fp_v2,
            "/work/downloads/fresh.pdf",
            EffectKind::DownloadSort,
            160,
        ))
        .unwrap();
    let live_ctx = DecisionContext {
        mode: state.mode,
        active_preset: Some(&active),
        ..DecisionContext::default()
    };
    let dispatched = state
        .queue
        .dispatch_next(&live_ctx, &state.fingerprint, 165)
        .expect("fresh eligible job should dispatch");
    assert_eq!(dispatched.0, 6);
    assert_eq!(dispatched.1.verdict, DecisionVerdict::AllowAuto);
    assert_eq!(state.queue.dispatched_count(), 1);
}

#[test]
fn scenario_b_extended_supply_chain_tool_skill_expiration_reset_and_revoke() {
    let fp = baseline_fingerprint();
    let mut fp_updated = fp.clone();
    fp_updated.tool_digest = String::from("sha256:tools-v2");
    fp_updated.skill_digest = String::from("sha256:skills-v2");

    let diff = detect_supply_chain_changes(&fp, &fp_updated);
    assert!(diff.changed);
    assert!(diff.requires_re_review);
    assert_eq!(diff.changes.len(), 2);
    assert_eq!(diff.changes[0].component, SupplyChainComponent::Tool);
    assert_eq!(diff.changes[1].component, SupplyChainComponent::Skill);

    let mut state = AutonomyState::new_with_defaults(100, fp.clone());
    state.enable_delegated_mode(100).unwrap();
    let preset_id = state.active_preset_id.clone().unwrap();
    state
        .queue
        .enqueue(make_queued_job(
            10,
            &preset_id,
            None,
            &fp,
            "/work/downloads/x.pdf",
            EffectKind::DownloadSort,
            110,
        ))
        .unwrap();

    let (sc_rep, invalidated) = state.on_supply_chain_changed(fp_updated.clone());
    assert!(sc_rep.changed);
    assert_eq!(invalidated, vec![10]);
    assert_eq!(
        state.queue.get(10).unwrap().state,
        QueuedJobState::BlockedRequiresReview(JobCancelReason::SupplyChainChanged)
    );

    // Preset expiration cancels queued jobs and drops back to Manual mode.
    state
        .queue
        .enqueue(make_queued_job(
            11,
            &preset_id,
            None,
            &fp_updated,
            "/work/downloads/y.pdf",
            EffectKind::DownloadSort,
            120,
        ))
        .unwrap();
    let exp_tick = state.active_preset().unwrap().expires_tick;
    let exp_report = state.check_expiration(exp_tick);
    assert!(exp_report.deactivated_active_preset);
    assert!(exp_report.expired_preset_ids.contains(&preset_id));
    assert_eq!(exp_report.cancelled_job_ids, vec![11]);
    assert_eq!(state.mode, AutonomyMode::Manual);
    assert!(state.active_preset().is_none());

    // Reset restores built-in starter defaults safely in Manual mode.
    let reset_cancelled = state.reset_to_defaults(exp_tick + 10);
    assert!(reset_cancelled.is_empty());
    assert_eq!(state.mode, AutonomyMode::Manual);
    assert!(state.active_preset().is_some());

    // Immediate revocation clears active preset, cancels queued jobs, and records tick.
    state.enable_delegated_mode(exp_tick + 10).unwrap();
    state
        .queue
        .enqueue(make_queued_job(
            12,
            &preset_id,
            None,
            &fp_updated,
            "/work/downloads/z.pdf",
            EffectKind::DownloadSort,
            exp_tick + 20,
        ))
        .unwrap();
    let rev = state.revoke_immediately(exp_tick + 30, "owner emergency stop");
    assert_eq!(rev.cancelled_job_ids, vec![12]);
    assert_eq!(state.mode, AutonomyMode::Manual);
    assert!(state.active_preset().is_none());
    assert_eq!(state.last_revoked_tick, Some(exp_tick + 30));
    assert_eq!(state.queue.dispatched_count(), 0);
}

#[test]
fn scenario_c_favorable_recommendation_decline_persists_across_reboot_with_zero_privilege_change() {
    let mut state = AutonomyState::new_with_defaults(1_000, baseline_fingerprint());
    let policy_before = state.compile_active_policy().unwrap();

    // Build 6 recent verified outcome samples with 0 reviewed errors for /work/notes drafts.
    let mut samples = Vec::new();
    for i in 0..6u64 {
        samples.push(OutcomeSample {
            sample_id: i + 1,
            actor: String::from("assistant"),
            actor_kind: AgentKind::InternalAssistant,
            resource_scope: PolicyScope::Workspace(String::from("/work/notes")),
            target_kind: TargetKind::WorkspacePath,
            actions: ActionMask::READ | ActionMask::CREATE,
            effect_kind: EffectKind::DraftCreate,
            verified_success: true,
            reviewed_error: false,
            observed_tick: 1_500 + i * 10,
        });
    }

    let req = RecommendationRequest {
        rule_id: "notes-draft-auto",
        actor: Some("assistant"),
        actor_kind: AgentKind::InternalAssistant,
        resource_scope: PolicyScope::Workspace(String::from("/work/notes")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::READ | ActionMask::CREATE,
        effect_kind: EffectKind::DraftCreate,
        max_ttl_ms: 60 * 60 * 1000,
        now_tick: 1_600,
        recency_window_ticks: 500,
    };

    let rec = generate_recommendation(&samples, &req, &state.declined_recommendations).unwrap();
    assert!(rec.favorable);
    assert_eq!(rec.sample_size, 6);
    assert_eq!(rec.verified_successes, 6);
    assert_eq!(rec.reviewed_errors, 0);
    assert_eq!(rec.recent_samples, 6);
    assert!(!rec.uncertainty_note.is_empty());
    assert!(rec.requires_explicit_human_acceptance);
    assert!(!rec.auto_expanded);
    assert!(!rec.previously_declined);

    // Reviewed errors immediately suppress favorability and highlight uncertainty.
    let mut error_samples = samples.clone();
    error_samples[0].reviewed_error = true;
    error_samples[0].verified_success = false;
    let cautious =
        generate_recommendation(&error_samples, &req, &state.declined_recommendations).unwrap();
    assert!(!cautious.favorable);
    assert_eq!(cautious.reviewed_errors, 1);
    assert!(cautious.uncertainty_note.contains("reviewed error"));
    assert!(cautious.requires_explicit_human_acceptance);
    assert!(!cautious.auto_expanded);

    // Sensitive effects can NEVER be recommended for auto-execution.
    let sensitive_req = RecommendationRequest {
        rule_id: "auto-send-mail",
        actor: Some("assistant"),
        actor_kind: AgentKind::InternalAssistant,
        resource_scope: PolicyScope::Service(String::from("net")),
        target_kind: TargetKind::Service,
        actions: ActionMask::WRITE,
        effect_kind: EffectKind::ExternalSend,
        max_ttl_ms: 60 * 60 * 1000,
        now_tick: 1_600,
        recency_window_ticks: 500,
    };
    assert_eq!(
        generate_recommendation(&samples, &sensitive_req, &state.declined_recommendations),
        Err(PresetError::ConfirmationBypassForbidden)
    );

    // Decline the favorable recommendation -> ZERO privilege change before or after reboot!
    state
        .decline_recommendation(&rec, 1_610, "owner keeps manual review for /work/notes")
        .unwrap();
    assert_eq!(state.compile_active_policy().unwrap(), policy_before);

    // Serialize and reload state to simulate a clean reboot.
    let serialized = serialize_autonomy_state(&state);
    assert!(serialized.contains(AUTONOMY_STATE_SCHEMA_VERSION));
    assert!(serialized.contains(AUTONOMY_PRESET_SCHEMA_VERSION));
    assert!(serialized.contains(&rec.recommendation_id));

    let reloaded = parse_autonomy_state(&serialized).unwrap();
    assert_eq!(reloaded.mode, AutonomyMode::Manual);
    assert_eq!(reloaded.queue.pending_count(), 0);
    assert!(reloaded.is_recommendation_declined(&rec.recommendation_id));
    assert_eq!(reloaded.compile_active_policy().unwrap(), policy_before);

    // Re-running recommendation after reboot remembers the decline and stays non-auto-expanded.
    let after_reboot =
        generate_recommendation(&samples, &req, &reloaded.declined_recommendations).unwrap();
    assert!(after_reboot.previously_declined);
    assert!(!after_reboot.favorable);
    assert!(!after_reboot.auto_expanded);
    assert!(after_reboot.requires_explicit_human_acceptance);

    // Verify /work/notes is STILL denied under the reloaded preset (zero privilege expansion!).
    let ctx_after = DecisionContext {
        mode: AutonomyMode::Delegated,
        active_preset: reloaded.active_preset(),
        ..DecisionContext::default()
    };
    let check_notes = evaluate_file_operation(
        &ctx_after,
        "assistant",
        AgentKind::InternalAssistant,
        "/work/notes/meeting.md",
        ActionMask::CREATE,
        EffectKind::DraftCreate,
        1_700,
    );
    assert_eq!(check_notes.verdict, DecisionVerdict::Deny);
    assert_eq!(check_notes.source, DecisionSource::DefaultDeny);
}

#[test]
fn scenario_d_layered_precedence_cites_exact_winning_source_and_defaults_to_deny() {
    let preset = starter_daily_workspace_preset(100);
    let download_req = OperationRequest {
        actor: String::from("assistant"),
        actor_kind: AgentKind::InternalAssistant,
        target: OperationTarget::Path(String::from("/work/downloads/pkg.tar")),
        action: ActionMask::WRITE,
        destination: None,
        effect_kind: EffectKind::DownloadSort,
        now_tick: 200,
    };

    // 1. GlobalPolicy Deny beats OrgPolicy, MissionLimit, ParentGrant, and Preset AllowAuto.
    let global_deny = [PolicyLayerEntry {
        layer: DecisionSource::GlobalPolicy,
        rule_id: String::from("global-lockdown-downloads"),
        actor: None,
        actor_kind: Some(AgentKind::InternalAssistant),
        scope: PolicyScope::Workspace(String::from("/work/downloads")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::WRITE,
        destination: None,
        verdict: DecisionVerdict::Deny,
        expires_tick: None,
        reason: String::from("global policy freezes downloads"),
    }];
    let org_req = [PolicyLayerEntry {
        layer: DecisionSource::OrgPolicy,
        rule_id: String::from("org-review-downloads"),
        actor: None,
        actor_kind: Some(AgentKind::InternalAssistant),
        scope: PolicyScope::Workspace(String::from("/work/downloads")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::WRITE,
        destination: None,
        verdict: DecisionVerdict::RequireExactApproval,
        expires_tick: None,
        reason: String::from("org policy requires review"),
    }];
    let mission_allow = [PolicyLayerEntry {
        layer: DecisionSource::MissionLimit,
        rule_id: String::from("mission-allow-downloads"),
        actor: None,
        actor_kind: Some(AgentKind::InternalAssistant),
        scope: PolicyScope::Workspace(String::from("/work/downloads")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::WRITE,
        destination: None,
        verdict: DecisionVerdict::AllowAuto,
        expires_tick: Some(500),
        reason: String::from("mission permits downloads"),
    }];

    let ctx_global = DecisionContext {
        mode: AutonomyMode::Delegated,
        global_rules: &global_deny,
        org_rules: &org_req,
        mission_limits: &mission_allow,
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };
    let dec = resolve_effective_decision(&ctx_global, &download_req);
    assert_eq!(dec.verdict, DecisionVerdict::Deny);
    assert_eq!(dec.source, DecisionSource::GlobalPolicy);
    assert_eq!(
        dec.matched_rule_id.as_deref(),
        Some("global-lockdown-downloads")
    );

    // 2. Without Global Deny, OrgPolicy RequireExactApproval overrides Mission & Preset AllowAuto.
    let ctx_org = DecisionContext {
        mode: AutonomyMode::Delegated,
        org_rules: &org_req,
        mission_limits: &mission_allow,
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };
    let dec_org = resolve_effective_decision(&ctx_org, &download_req);
    assert_eq!(dec_org.verdict, DecisionVerdict::RequireExactApproval);
    assert_eq!(dec_org.source, DecisionSource::OrgPolicy);
    assert_eq!(
        dec_org.matched_rule_id.as_deref(),
        Some("org-review-downloads")
    );

    // 3. MissionLimit Deny beats Preset AllowAuto and cites MissionLimit.
    let mission_deny = [PolicyLayerEntry {
        layer: DecisionSource::MissionLimit,
        rule_id: String::from("mission-freeze-downloads"),
        actor: None,
        actor_kind: Some(AgentKind::InternalAssistant),
        scope: PolicyScope::Workspace(String::from("/work/downloads")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::WRITE,
        destination: None,
        verdict: DecisionVerdict::Deny,
        expires_tick: Some(500),
        reason: String::from("mission excludes /work/downloads"),
    }];
    let ctx_mission = DecisionContext {
        mode: AutonomyMode::Delegated,
        mission_limits: &mission_deny,
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };
    let dec_mission = resolve_effective_decision(&ctx_mission, &download_req);
    assert_eq!(dec_mission.verdict, DecisionVerdict::Deny);
    assert_eq!(dec_mission.source, DecisionSource::MissionLimit);

    // 4. Expired ParentGrant denies even when Preset allows; missing live ParentGrant denies.
    let expired_parent = [PolicyLayerEntry {
        layer: DecisionSource::ParentGrant,
        rule_id: String::from("grant-42"),
        actor: None,
        actor_kind: Some(AgentKind::InternalAssistant),
        scope: PolicyScope::Workspace(String::from("/work/downloads")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::WRITE,
        destination: None,
        verdict: DecisionVerdict::AllowAuto,
        expires_tick: Some(150),
        reason: String::from("session grant"),
    }];
    let ctx_expired_parent = DecisionContext {
        mode: AutonomyMode::Delegated,
        parent_grants: &expired_parent,
        require_live_parent_grant: true,
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };
    let dec_parent = resolve_effective_decision(&ctx_expired_parent, &download_req);
    assert_eq!(dec_parent.verdict, DecisionVerdict::Deny);
    assert_eq!(dec_parent.source, DecisionSource::ParentGrant);

    // 5. ManualOverride beats everything.
    let ctx_manual_override = DecisionContext {
        mode: AutonomyMode::Delegated,
        manual_override: Some(DecisionVerdict::RequireExactApproval),
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };
    let dec_manual = resolve_effective_decision(&ctx_manual_override, &download_req);
    assert_eq!(dec_manual.verdict, DecisionVerdict::RequireExactApproval);
    assert_eq!(dec_manual.source, DecisionSource::ManualOverride);

    // 6. Unresolved authority defaults strictly to Deny (DecisionSource::DefaultDeny).
    let ctx_unresolved = DecisionContext {
        mode: AutonomyMode::Delegated,
        active_preset: Some(&preset),
        ..DecisionContext::default()
    };
    let unresolved = evaluate_file_operation(
        &ctx_unresolved,
        "assistant",
        AgentKind::InternalAssistant,
        "/work/finances/ledger.csv",
        ActionMask::READ,
        EffectKind::Custom,
        200,
    );
    assert_eq!(unresolved.verdict, DecisionVerdict::Deny);
    assert_eq!(unresolved.source, DecisionSource::DefaultDeny);
}

#[test]
fn scenario_e_compiler_round_trips_policy_with_zero_tiers_and_rejects_invalid_inputs() {
    let daily = starter_daily_workspace_preset(100);
    let coding = starter_branch_coding_preset(100);

    // Compile both built-in presets and verify exact round-trip via render_policy / parse_policy.
    for preset in [&daily, &coding] {
        let compiled = compile_preset_to_policy(preset).unwrap();
        // Forbidden original-delete rules MUST NOT emit any allowing PolicyRule.
        assert!(
            compiled
                .rules
                .iter()
                .all(|r| !r.actions.contains(ActionMask::DELETE)),
            "compiled AgentPolicy must never grant original DELETE"
        );
        // External sends MUST retain ConfirmationPolicy::Required.
        let send_rule = compiled
            .rules
            .iter()
            .find(|r| r.scope == PolicyScope::Service(String::from("net")))
            .expect("expected compiled service:net rule");
        assert_eq!(send_rule.confirmation, ConfirmationPolicy::Required);

        let rendered = render_policy(&compiled);
        let lower = rendered.to_ascii_lowercase();
        for forbidden in ["tier =", "level =", "medium", "high", "total", "low"] {
            assert!(
                !lower.contains(forbidden),
                "rendered policy must never contain coarse tier token '{forbidden}':\n{rendered}"
            );
        }
        let reparsed = parse_policy(&rendered).unwrap();
        assert_eq!(reparsed, compiled);
    }

    // Preview produces plain-language summary, rule diffs, and concrete policy text.
    let mut edited = daily.clone();
    edited.remove_rule("draft-create");
    edited
        .upsert_rule(AutonomyRule {
            rule_id: String::from("docs-read"),
            actor: Some(String::from("assistant")),
            actor_kind: Some(AgentKind::InternalAssistant),
            resource_scope: PolicyScope::Workspace(String::from("/work/docs")),
            target_kind: TargetKind::WorkspacePath,
            actions: ActionMask::READ,
            destination: None,
            effect_kind: EffectKind::Custom,
            max_ttl_ms: 30 * 60 * 1000,
            confirmation: RuleConfirmation::None,
        })
        .unwrap();
    let preview = preview_preset(Some(&daily), &edited).unwrap();
    assert!(
        preview
            .rule_diffs
            .iter()
            .any(|d| d.rule_id == "docs-read" && d.kind == RuleDiffKind::Added)
    );
    assert!(
        preview
            .rule_diffs
            .iter()
            .any(|d| d.rule_id == "draft-create" && d.kind == RuleDiffKind::Removed)
    );
    assert!(
        preview
            .sensitive_guards
            .iter()
            .any(|g| g.contains("FORBIDDEN"))
    );
    assert!(parse_policy(&preview.compiled_policy_text).is_ok());

    // Reject coarse tier keywords in preset_id, title, and rule_id.
    let mut bad_tier = daily.clone();
    bad_tier.preset_id = String::from("tier-high");
    assert_eq!(
        compile_preset_to_policy(&bad_tier),
        Err(PresetError::CoarseTierForbidden)
    );

    let mut bad_title = daily.clone();
    bad_title.title = String::from("Medium Trust Level");
    assert_eq!(
        compile_preset_to_policy(&bad_title),
        Err(PresetError::CoarseTierForbidden)
    );

    let mut bad_rule_id = daily.clone();
    bad_rule_id.rules[0].rule_id = String::from("total-access");
    assert_eq!(
        compile_preset_to_policy(&bad_rule_id),
        Err(PresetError::CoarseTierForbidden)
    );

    // Reject unbounded/zero/overlong TTL on rule and preset.
    let mut zero_ttl = daily.clone();
    zero_ttl.rules[0].max_ttl_ms = 0;
    assert_eq!(
        compile_preset_to_policy(&zero_ttl),
        Err(PresetError::InvalidTtl)
    );

    let mut over_ttl = daily.clone();
    over_ttl.rules[0].max_ttl_ms = MAX_AGENT_TTL + 1;
    assert_eq!(
        compile_preset_to_policy(&over_ttl),
        Err(PresetError::InvalidTtl)
    );

    let mut unbounded_preset = daily.clone();
    unbounded_preset.expires_tick = unbounded_preset
        .created_tick
        .saturating_add(ms_to_ticks(MAX_AGENT_TTL) + 1);
    assert_eq!(
        compile_preset_to_policy(&unbounded_preset),
        Err(PresetError::InvalidTtl)
    );

    // Reject /vault and wildcard global/root scopes.
    let mut vault_preset = daily.clone();
    vault_preset.rules[0].resource_scope = PolicyScope::Workspace(String::from("/vault/keys"));
    assert_eq!(
        compile_preset_to_policy(&vault_preset),
        Err(PresetError::VaultScopeForbidden)
    );

    let mut wildcard_preset = daily.clone();
    wildcard_preset.rules[0].resource_scope = PolicyScope::Workspace(String::from("*"));
    assert_eq!(
        compile_preset_to_policy(&wildcard_preset),
        Err(PresetError::WildcardForbidden)
    );

    let mut root_preset = daily.clone();
    root_preset.rules[0].resource_scope = PolicyScope::Workspace(String::from("/"));
    assert_eq!(
        compile_preset_to_policy(&root_preset),
        Err(PresetError::WildcardForbidden)
    );

    // Reject bypassing ConfirmationPolicy::Required on external sends or permitting original delete.
    let mut send_bypass = daily.clone();
    send_bypass.rules[3].confirmation = RuleConfirmation::None;
    assert_eq!(
        compile_preset_to_policy(&send_bypass),
        Err(PresetError::ConfirmationBypassForbidden)
    );

    let mut delete_bypass = daily.clone();
    delete_bypass.rules[4].confirmation = RuleConfirmation::Required;
    assert_eq!(
        compile_preset_to_policy(&delete_bypass),
        Err(PresetError::OriginalDeletionForbidden)
    );

    // Tampered persisted state with coarse tier key or /vault fails closed on parse.
    let bad_state = "format=rustic-autonomy-state-v1\ntier=high\n";
    assert_eq!(
        parse_autonomy_state(bad_state),
        Err(PresetError::CoarseTierForbidden)
    );
    let tampered = serialize_autonomy_state(&AutonomyState::new_with_defaults(
        100,
        baseline_fingerprint(),
    ))
    .replace("scope=/work/downloads", "scope=/vault/secrets");
    assert_eq!(
        parse_autonomy_state(&tampered),
        Err(PresetError::VaultScopeForbidden)
    );

    // Verify AutonomyState::compile_preset_to_policy method works identically.
    let mgr = AutonomyState::new_with_defaults(100, baseline_fingerprint());
    let compiled_via_mgr = mgr.compile_preset_to_policy(&daily).unwrap();
    assert_eq!(compiled_via_mgr, compile_preset_to_policy(&daily).unwrap());
}

#[test]
fn coding_agent_preset_and_recommendation_uncertainty_edge_cases() {
    let mut coding = starter_branch_coding_preset(100);
    // BranchOnly rule targeting an explicit /missions/<id>/work path compiles to concrete /work.
    coding
        .upsert_rule(AutonomyRule {
            rule_id: String::from("pinned-mission-branch"),
            actor: Some(String::from("codex")),
            actor_kind: Some(AgentKind::ExternalMcp),
            resource_scope: PolicyScope::Workspace(String::from("/missions/12/work")),
            target_kind: TargetKind::BranchOnly,
            actions: ActionMask::READ | ActionMask::WRITE,
            destination: None,
            effect_kind: EffectKind::BranchCodeEdit,
            max_ttl_ms: 60 * 60 * 1000,
            confirmation: RuleConfirmation::None,
        })
        .unwrap();
    let compiled = compile_preset_to_policy(&coding).unwrap();
    let reparsed = parse_policy(&render_policy(&compiled)).unwrap();
    assert_eq!(reparsed, compiled);

    let ctx = DecisionContext {
        mode: AutonomyMode::Delegated,
        active_preset: Some(&coding),
        ..DecisionContext::default()
    };
    assert_eq!(
        evaluate_file_operation(
            &ctx,
            "codex",
            AgentKind::ExternalMcp,
            "/work/main.rs",
            ActionMask::READ,
            EffectKind::Custom,
            150,
        )
        .verdict,
        DecisionVerdict::AllowAuto
    );
    assert_eq!(
        evaluate_file_operation(
            &ctx,
            "codex",
            AgentKind::ExternalMcp,
            "/missions/12/work/main.rs",
            ActionMask::WRITE,
            EffectKind::BranchCodeEdit,
            150,
        )
        .verdict,
        DecisionVerdict::AllowAuto
    );
    assert_eq!(
        evaluate_file_operation(
            &ctx,
            "codex",
            AgentKind::ExternalMcp,
            "/work/main.rs",
            ActionMask::WRITE,
            EffectKind::BranchCodeEdit,
            150,
        )
        .verdict,
        DecisionVerdict::Deny
    );

    // Zero samples, small sample size, and stale samples all report uncertainty and stay non-favorable.
    let req = RecommendationRequest {
        rule_id: "docs-auto-write",
        actor: Some("assistant"),
        actor_kind: AgentKind::InternalAssistant,
        resource_scope: PolicyScope::Workspace(String::from("/work/docs")),
        target_kind: TargetKind::WorkspacePath,
        actions: ActionMask::WRITE,
        effect_kind: EffectKind::DraftCreate,
        max_ttl_ms: 30 * 60 * 1000,
        now_tick: 10_000,
        recency_window_ticks: 500,
    };
    let empty_rec = generate_recommendation(&[], &req, &[]).unwrap();
    assert!(!empty_rec.favorable);
    assert_eq!(empty_rec.sample_size, 0);
    assert!(empty_rec.requires_explicit_human_acceptance);
    assert!(!empty_rec.auto_expanded);

    let stale_samples: Vec<OutcomeSample> = (0..6u64)
        .map(|i| OutcomeSample {
            sample_id: i + 1,
            actor: String::from("assistant"),
            actor_kind: AgentKind::InternalAssistant,
            resource_scope: PolicyScope::Workspace(String::from("/work/docs")),
            target_kind: TargetKind::WorkspacePath,
            actions: ActionMask::WRITE,
            effect_kind: EffectKind::DraftCreate,
            verified_success: true,
            reviewed_error: false,
            observed_tick: 100 + i,
        })
        .collect();
    let stale_rec = generate_recommendation(&stale_samples, &req, &[]).unwrap();
    assert!(!stale_rec.favorable);
    assert_eq!(stale_rec.recent_samples, 0);
    assert!(stale_rec.uncertainty_note.contains("stale"));
    assert!(stale_rec.requires_explicit_human_acceptance);
    assert!(!stale_rec.auto_expanded);
}
