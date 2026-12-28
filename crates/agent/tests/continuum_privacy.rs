// SPDX-License-Identifier: Apache-2.0
//! Integration tests covering `#357`: Continuum Privacy, Bounded History Retention,
//! Revocation Invalidation, and Crash-Safe Compaction Recovery.
//!
//! Scenarios verified:
//! - Policy validation (`ADR-0002` zero coarse tiers, `ADR-0007` non-overridable structural
//!   exclusions, strict `independent_of_agent_memory == true` enforcement).
//! - Scenario A: Synthetic markers across `/vault/...`, `/etc/shadow`, `/etc/keyring`,
//!   protected prompts (`ADR-0007`), raw input streams, credentials, unrelated app data,
//!   and user-excluded paths have ZERO presence across journal entries, UI listings,
//!   causal graphs, error messages, derived caches, evidence gaps, audit links, and
//!   exported diagnostics.
//! - Scenario B: Revoking a source during preview AND expiring a required revision
//!   immediately invalidates affected plans and derived caches, refuses promotion with
//!   safe opaque explanations that never leak restricted paths, relationships, or hidden
//!   record counts, and leaves unrelated authorized plans unaffected.
//! - Scenario C: Repeated capture and cleanup under small quotas with deterministic
//!   compaction interruption across every intermediate phase followed by reboot recovery
//!   keeps retained journal/pinned bytes within quota, releases abandoned pins, records
//!   explicit `EvidenceGap`s, preserves 100% of Plane 3 `AuditObligationLink`s and
//!   unrelated live workspace files, and keeps manual file operations available when
//!   `capture_enabled == false`.

use rustic_agent::{
    AuditObligationKind, CONTINUUM_PRIVACY_SCHEMA_VERSION, CallerAuthView, CaptureEventInput,
    CaptureOutcome, CaptureSourceKind, CompactInterruptPoint, CompactionPhase,
    ContinuumPrivacyPolicy, ContinuumPrivacyStore, CoverageLossReason, DerivedCacheInput,
    ExclusionReason, GapReason, JournalOpKind, ManualFileOpKind, ManualFileOpRequest,
    NewRecoveryPlanParams, PinRevisionRequest, PrivacyError, PromotionCheckResult,
    RecoveryPlanState, execute_manual_file_op_allowed, redact_continuum_text,
};
use rustic_crypto::sha256;

fn digest_of(tag: &str) -> [u8; 32] {
    sha256(tag.as_bytes())
}

fn valid_hex_hash(seed: &str) -> String {
    let mut out = String::with_capacity(64);
    for b in sha256(seed.as_bytes()) {
        use core::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn capture_event(
    source_kind: CaptureSourceKind,
    path: &str,
    rev: &str,
    tick: u64,
    note: &str,
    probe: Option<&str>,
    parent: Option<u64>,
) -> CaptureEventInput {
    CaptureEventInput {
        source_kind,
        path: String::from(path),
        revision_id: String::from(rev),
        content_digest: digest_of(&format!("{path}:{rev}")),
        operation: JournalOpKind::Modify,
        tick,
        causal_parent_seq: parent,
        audit_seq: Some(tick),
        metadata_note: String::from(note),
        content_probe: probe.map(String::from),
    }
}

fn capture_file(path: &str, rev: &str, tick: u64, note: &str) -> CaptureEventInput {
    capture_event(
        CaptureSourceKind::WorkspaceFile,
        path,
        rev,
        tick,
        note,
        None,
        None,
    )
}

fn pin_req(rev: &str, scope: &str, bytes: usize, expires_at_tick: u64) -> PinRevisionRequest {
    PinRevisionRequest {
        revision_id: String::from(rev),
        scope_path: String::from(scope),
        content_digest: digest_of(&format!("{scope}:{rev}")),
        pinned_bytes: bytes,
        expires_at_tick,
    }
}

fn plan_params(
    plan_id: u64,
    label: &str,
    scopes: &[&str],
    pins: Vec<PinRevisionRequest>,
    expires_at_tick: u64,
) -> NewRecoveryPlanParams {
    NewRecoveryPlanParams {
        plan_id,
        label: String::from(label),
        source_scopes: scopes.iter().map(|s| String::from(*s)).collect(),
        required_revisions: pins,
        expires_at_tick,
    }
}

fn cache_input(
    key: &str,
    plan_id: Option<u64>,
    scopes: &[&str],
    revs: &[&str],
    seqs: &[u64],
    summary: &str,
    tick: u64,
) -> DerivedCacheInput {
    DerivedCacheInput {
        cache_key: String::from(key),
        plan_id,
        source_scopes: scopes.iter().map(|s| String::from(*s)).collect(),
        revision_ids: revs.iter().map(|r| String::from(*r)).collect(),
        journal_seqs: seqs.to_vec(),
        summary: String::from(summary),
        created_tick: tick,
    }
}

fn manual_op(
    op: ManualFileOpKind,
    path: &str,
    target_path: Option<&str>,
    rev: &str,
    tick: u64,
) -> ManualFileOpRequest {
    ManualFileOpRequest {
        op,
        path: String::from(path),
        target_path: target_path.map(String::from),
        revision_id: String::from(rev),
        content_digest: digest_of("manual-content"),
        size_bytes: 64,
        audit_seq: Some(tick),
        metadata_note: String::from("owner direct edit"),
    }
}

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| String::from(*s)).collect()
}

fn must_record(store: &mut ContinuumPrivacyStore, ev: CaptureEventInput) -> u64 {
    match store.record_capture(ev) {
        CaptureOutcome::Recorded { seq, .. } => seq,
        other => panic!("expected Recorded, got {other:?}"),
    }
}

fn has_cache(store: &ContinuumPrivacyStore, caller: &CallerAuthView, key: &str) -> bool {
    store.lookup_derived_cache(caller, key).unwrap().is_some()
}

fn assert_rejected(
    store: &ContinuumPrivacyStore,
    plan_id: u64,
    caller: &CallerAuthView,
    tick: u64,
    expected: CoverageLossReason,
) -> String {
    match store.check_promotion(plan_id, caller, tick) {
        PromotionCheckResult::Rejected {
            plan_id: pid,
            reason,
            opaque_explanation,
        } => {
            assert_eq!(pid, plan_id);
            assert_eq!(reason, expected);
            opaque_explanation
        }
        other => panic!("expected Rejected({expected:?}) for plan {plan_id}, got {other:?}"),
    }
}

#[test]
fn policy_enforces_adr0002_no_coarse_tiers_structural_exclusions_and_agent_memory_independence() {
    // Rejects coupling to agent memory (`independent_of_agent_memory` must be true).
    let mut bad_mem = ContinuumPrivacyPolicy::new(
        "space-local",
        strs(&["/work/proj"]),
        vec![],
        4096,
        4096,
        10_000,
    )
    .unwrap();
    bad_mem.independent_of_agent_memory = false;
    assert_eq!(
        ContinuumPrivacyStore::new(bad_mem).unwrap_err(),
        PrivacyError::AgentMemoryCouplingForbidden
    );

    // Rejects coarse permission tiers (`ADR-0002`) in space_id or scopes.
    for tier in ["low", "medium", "high", "total", "tier", "trust_level", "*"] {
        let err =
            ContinuumPrivacyPolicy::new(tier, strs(&["/work/proj"]), vec![], 4096, 4096, 10_000)
                .unwrap_err();
        assert!(
            matches!(
                err,
                PrivacyError::CoarseTierForbidden | PrivacyError::InvalidSpaceId
            ),
            "tier {tier} must fail closed"
        );
    }

    // Rejects root wildcard scope `/`.
    assert_eq!(
        ContinuumPrivacyPolicy::new("space-1", strs(&["/"]), vec![], 4096, 4096, 10_000)
            .unwrap_err(),
        PrivacyError::WildcardScopeForbidden
    );

    // Non-overridable structural exclusions CANNOT be placed into included_scopes.
    for forbidden in [
        "/vault",
        "/vault/keys",
        "/var/vault.rfsenc",
        "/missions/7/vault/secrets",
        "/etc/shadow",
        "/etc/keyring",
        "/etc/keyring/master",
        "/sys/trusted-prompt/modal",
        "/work/TRUSTED_PROMPT_ALLOW",
        "/dev/input/event0",
        "/sys/raw-input/kbd",
    ] {
        assert_eq!(
            ContinuumPrivacyPolicy::new("space-1", strs(&[forbidden]), vec![], 4096, 4096, 10_000)
                .unwrap_err(),
            PrivacyError::HardExcludedScopeForbidden,
            "hard-excluded path {forbidden} must never be includable"
        );
    }
}

#[test]
fn scenario_a_zero_synthetic_marker_leakage_across_all_surfaces() {
    let custom_marker = "CANARY_CUSTOM_XYZ_9042";
    let policy = ContinuumPrivacyPolicy::new(
        "space-alpha",
        strs(&["/work/project"]),
        strs(&["/work/project/private"]),
        8192,
        8192,
        50_000,
    )
    .unwrap()
    .with_synthetic_marker(custom_marker)
    .unwrap();
    let mut store = ContinuumPrivacyStore::new(policy).unwrap();

    // Seed one legitimate authorized entry to verify normal metadata still works.
    let ok_outcome = store.record_capture(capture_file(
        "/work/project/src/main.rs",
        "rev-main-1",
        100,
        "updated parser",
    ));
    assert!(matches!(
        ok_outcome,
        CaptureOutcome::Recorded { seq: 1, .. }
    ));

    let synthetic_markers = [
        "SYNTHETIC_SECRET_VAULT_A1",
        "SYNTHETIC_SECRET_SHADOW_A2",
        "SYNTHETIC_SECRET_KEYRING_A3",
        "CANARY_PROMPT_A4",
        "CANARY_RAW_INPUT_A5",
        "sk-canaryA6livekey999",
        "ghp_canaryA7githubtoken",
        "canaryA8jwtbearer",
        "canaryA9querytok",
        "canaryA10passphrase",
        "SYNTHETIC_SECRET_INLINE_A11",
        "CANARY_UNRELATED_APP_A12",
        "CANARY_USER_EXCLUDED_A13",
        custom_marker,
    ];

    use CaptureSourceKind as Kind;
    use ExclusionReason as Reason;
    type BlockedRow<'a> = (Kind, &'a str, &'a str, Option<&'a str>, Reason);
    let inline_custom = format!("inline marker {custom_marker}");
    let blocked_rows: &[BlockedRow<'_>] = &[
        (
            Kind::WorkspaceFile,
            "/vault/keys/SYNTHETIC_SECRET_VAULT_A1.key",
            "vault SYNTHETIC_SECRET_VAULT_A1",
            Some("SYNTHETIC_SECRET_VAULT_A1"),
            Reason::ProtectedVaultPath,
        ),
        (
            Kind::WorkspaceFile,
            "/etc/shadow",
            "SYNTHETIC_SECRET_SHADOW_A2",
            None,
            Reason::ProtectedSystemSecretPath,
        ),
        (
            Kind::WorkspaceFile,
            "/etc/keyring/SYNTHETIC_SECRET_KEYRING_A3.db",
            "SYNTHETIC_SECRET_KEYRING_A3",
            None,
            Reason::ProtectedSystemSecretPath,
        ),
        (
            Kind::ProtectedPrompt,
            "/work/project/TRUSTED_PROMPT_ALLOW",
            "ADR-0007 CANARY_PROMPT_A4",
            Some("CANARY_PROMPT_A4"),
            Reason::ProtectedPrompt,
        ),
        (
            Kind::RawInputStream,
            "/work/project/input",
            "keys CANARY_RAW_INPUT_A5",
            Some("CANARY_RAW_INPUT_A5"),
            Reason::RawInputStream,
        ),
        (
            Kind::CredentialStore,
            "/work/project/creds",
            "sk-canaryA6livekey999",
            None,
            Reason::CredentialMaterial,
        ),
        (
            Kind::WorkspaceFile,
            "/work/project/config.env",
            "ghp_canaryA7githubtoken Bearer canaryA8jwtbearer token=canaryA9querytok password=canaryA10passphrase",
            Some("SYNTHETIC_SECRET_INLINE_A11"),
            Reason::SensitiveSecretMarker,
        ),
        (
            Kind::UnrelatedAppData,
            "/apps/mail/CANARY_UNRELATED_APP_A12.db",
            "CANARY_UNRELATED_APP_A12",
            None,
            Reason::UnrelatedAppData,
        ),
        (
            Kind::WorkspaceFile,
            "/work/project/private/CANARY_USER_EXCLUDED_A13.txt",
            "private CANARY_USER_EXCLUDED_A13",
            None,
            Reason::UserExcludedScope,
        ),
        (
            Kind::WorkspaceFile,
            "/work/project/src/notes.md",
            &inline_custom,
            None,
            Reason::SensitiveSecretMarker,
        ),
    ];

    let mut rejection_messages: Vec<String> = Vec::new();
    for (idx, &(kind, path, note, probe, expected_reason)) in blocked_rows.iter().enumerate() {
        let rev = format!("rev-b-{idx}");
        let ev = capture_event(kind, path, &rev, 101 + idx as u64, note, probe, None);
        match store.record_capture(ev) {
            CaptureOutcome::Excluded {
                reason,
                opaque_message,
            } => {
                assert_eq!(reason, expected_reason);
                rejection_messages.push(String::from(opaque_message));
            }
            other => panic!("expected exclusion {expected_reason:?}, got {other:?}"),
        }
    }

    // Attempt to sneak markers into derived cache -> fails closed with zero echo.
    let cache_err = store
        .put_derived_cache(cache_input(
            "cache-bad-1",
            None,
            &["/work/project"],
            &["rev-main-1"],
            &[1],
            &format!("leaked {custom_marker} sk-canaryA6livekey999"),
            111,
        ))
        .unwrap_err();
    assert_eq!(cache_err, PrivacyError::SensitiveMarkerRejected);
    rejection_messages.push(String::from(cache_err.opaque_message()));

    let vault_cache_err = store
        .put_derived_cache(cache_input(
            "cache-vault",
            None,
            &["/vault/keys/SYNTHETIC_SECRET_VAULT_A1.key"],
            &[],
            &[],
            "ok",
            112,
        ))
        .unwrap_err();
    assert_eq!(vault_cache_err, PrivacyError::HardExcludedScopeForbidden);
    rejection_messages.push(String::from(vault_cache_err.opaque_message()));

    assert_eq!(store.journal_entry_count(), 1);
    assert_eq!(store.derived_cache_len(), 0);

    // Check UI listings, causal graph, derived cache, evidence gaps, audit links, and diagnostics
    // under BOTH non-admin and admin CallerAuthView.
    let non_admin = CallerAuthView::scoped("space-alpha", strs(&["/work/project"]));
    let admin = CallerAuthView::admin("space-alpha", vec![]);
    let ui_non_admin = store.list_ui_entries(&non_admin).unwrap();
    let ui_admin = store.list_ui_entries(&admin).unwrap();
    assert_eq!((ui_non_admin.len(), ui_admin.len()), (1, 1));
    assert_eq!(store.traverse_causal_graph(&admin, 1, 16).unwrap().len(), 1);
    assert!(!has_cache(&store, &admin, "cache-bad-1"));

    let diag_non_admin = store.export_redacted_diagnostics(&non_admin).unwrap();
    let diag_admin = store.export_redacted_diagnostics(&admin).unwrap();
    assert_eq!(
        diag_non_admin.schema_version,
        CONTINUUM_PRIVACY_SCHEMA_VERSION
    );
    assert!(diag_non_admin.independent_of_agent_memory && diag_admin.independent_of_agent_memory);

    let mut all_outputs = format!(
        "{}\n{}\n{}",
        diag_non_admin.rendered_text,
        diag_admin.rendered_text,
        rejection_messages.join("\n")
    );
    for e in ui_admin.iter().chain(ui_non_admin.iter()) {
        all_outputs.push_str(&format!(
            "\n{} {} {}",
            e.path, e.revision_id, e.metadata_note
        ));
    }
    for n in store.traverse_causal_graph(&admin, 1, 16).unwrap() {
        all_outputs.push_str(&format!("\n{} {}", n.path, n.revision_id));
    }
    for g in store.evidence_gaps() {
        all_outputs.push_str(&format!("\n{}", g.opaque_detail));
    }
    for a in store.audit_obligation_links() {
        all_outputs.push_str(&format!("\n{}", a.opaque_summary));
    }
    for marker in synthetic_markers {
        assert!(!all_outputs.contains(marker), "marker `{marker}` leaked!");
    }

    // Defense-in-depth redaction helper scrubs every built-in and custom marker directly.
    let redacted = redact_continuum_text(
        "Bearer canaryA8jwtbearer sk-canaryA6livekey999 /vault/x /etc/shadow /etc/keyring/k SYNTHETIC_SECRET_123 CANARY_CUSTOM_XYZ_9042 TRUSTED_PROMPT_ALLOW",
        &strs(&[custom_marker]),
    );
    for leaked in [
        "canaryA8jwtbearer",
        "canaryA6livekey999",
        "/vault/x",
        "/etc/keyring/k",
        "SYNTHETIC_SECRET_123",
        custom_marker,
        "TRUSTED_PROMPT_ALLOW",
    ] {
        assert!(!redacted.contains(leaked), "failed to redact `{leaked}`");
    }

    // Retroactively excluding a previously captured scope scrubs its journal entries immediately.
    store.add_excluded_scope("/work/project/src", 120).unwrap();
    assert_eq!(store.journal_entry_count(), 0);
}

#[test]
fn scenario_b_revocation_invalidation_revision_expiration_and_non_leaking_diagnostics() {
    let policy = ContinuumPrivacyPolicy::new(
        "space-beta",
        strs(&["/work/public", "/work/restricted"]),
        vec![],
        16_384,
        16_384,
        50_000,
    )
    .unwrap();
    let mut store = ContinuumPrivacyStore::new(policy).unwrap();

    // Capture restricted source, then a public child referencing the restricted seq as causal parent.
    let seq_restricted = must_record(
        &mut store,
        capture_file(
            "/work/restricted/secret-merger-budget.xlsx",
            "rev-r1",
            200,
            "restricted merger forecast",
        ),
    );
    let seq_public_child = must_record(
        &mut store,
        capture_event(
            CaptureSourceKind::WorkspaceFile,
            "/work/public/summary.md",
            "rev-p1",
            205,
            "public summary",
            None,
            Some(seq_restricted),
        ),
    );

    // Plan 1: cross-scope (`/work/public` + `/work/restricted`) -> invalidated by revocation.
    // Plan 2: `/work/public` + `rev-expiring` -> invalidated by revision expiration.
    // Plan 3: `/work/public` + `rev-p1` -> unrelated authorized plan, stays healthy.
    let p1 = plan_params(
        1,
        "cross-scope-restore",
        &["/work/public", "/work/restricted"],
        vec![
            pin_req(
                "rev-r1",
                "/work/restricted/secret-merger-budget.xlsx",
                512,
                10_000,
            ),
            pin_req("rev-p1", "/work/public/summary.md", 256, 10_000),
        ],
        10_000,
    );
    let p2 = plan_params(
        2,
        "expiring-rev-restore",
        &["/work/public"],
        vec![pin_req(
            "rev-expiring",
            "/work/public/draft.md",
            256,
            10_000,
        )],
        10_000,
    );
    let p3 = plan_params(
        3,
        "authorized-public-restore",
        &["/work/public"],
        vec![pin_req("rev-p1", "/work/public/summary.md", 256, 10_000)],
        10_000,
    );
    store.create_recovery_plan(p1, 210).unwrap();
    store.create_recovery_plan(p2, 211).unwrap();
    store.create_recovery_plan(p3, 212).unwrap();

    for c in [
        cache_input(
            "preview-plan-1",
            Some(1),
            &["/work/public", "/work/restricted"],
            &["rev-r1", "rev-p1"],
            &[seq_restricted, seq_public_child],
            "cached plan 1 preview",
            215,
        ),
        cache_input(
            "preview-plan-2",
            Some(2),
            &["/work/public"],
            &["rev-expiring"],
            &[],
            "cached plan 2 preview",
            216,
        ),
        cache_input(
            "preview-plan-3",
            Some(3),
            &["/work/public"],
            &["rev-p1"],
            &[seq_public_child],
            "cached plan 3 preview",
            217,
        ),
    ] {
        store.put_derived_cache(c).unwrap();
    }

    let public_caller = CallerAuthView::scoped("space-beta", strs(&["/work/public"]));
    let admin_caller = CallerAuthView::admin("space-beta", vec![]);
    let wrong_space_caller = CallerAuthView::scoped("space-other", strs(&["/work/public"]));
    assert_eq!(
        store.list_ui_entries(&wrong_space_caller).unwrap_err(),
        PrivacyError::SpaceMismatch
    );

    // Before revocation, `public_caller` sees neither restricted files nor cross-scope parent link.
    let ui_before = store.list_ui_entries(&public_caller).unwrap();
    assert_eq!(ui_before.len(), 1);
    assert_eq!(ui_before[0].path, "/work/public/summary.md");
    assert_eq!(ui_before[0].causal_parent_seq, None);

    let graph_before = store
        .traverse_causal_graph(&public_caller, seq_public_child, 8)
        .unwrap();
    assert_eq!(graph_before.len(), 1);
    assert_eq!(graph_before[0].parent_seq, None);
    assert!(!has_cache(&store, &public_caller, "preview-plan-1"));
    assert!(has_cache(&store, &public_caller, "preview-plan-3"));
    assert_rejected(
        &store,
        1,
        &public_caller,
        220,
        CoverageLossReason::CallerUnauthorized,
    );

    // Revoke `/work/restricted` during preview.
    let revoke_report = store.on_source_revoked("/work/restricted", 250);
    assert_eq!(revoke_report.invalidated_plan_ids, vec![1]);
    assert!(revoke_report.cache_invalidated);
    assert!(!has_cache(&store, &admin_caller, "preview-plan-1"));
    let promo_1_explanation = assert_rejected(
        &store,
        1,
        &admin_caller,
        255,
        CoverageLossReason::SourceRevoked,
    );

    // Expire `rev-expiring` required by Plan 2.
    let exp_report = store.on_revision_expired("rev-expiring", 260);
    assert_eq!(exp_report.affected_plan_ids, vec![2]);
    assert!(!exp_report.gap_ids.is_empty());
    assert!(!has_cache(&store, &public_caller, "preview-plan-2"));
    assert!(
        store
            .evidence_gaps()
            .iter()
            .any(|g| g.plan_id == Some(2) && g.reason == GapReason::RevisionExpired)
    );
    assert_rejected(
        &store,
        2,
        &public_caller,
        265,
        CoverageLossReason::RequiredRevisionExpired,
    );

    // Unrelated authorized Plan 3 stays healthy and promotable.
    assert!(has_cache(&store, &public_caller, "preview-plan-3"));
    assert_eq!(
        store.promote_plan(3, &public_caller, 271),
        PromotionCheckResult::Allowed {
            plan_id: 3,
            verified_revisions: 1,
        }
    );
    assert_eq!(
        store.recovery_plan(3).unwrap().state,
        RecoveryPlanState::Promoted
    );

    // Non-leaking check across revocation report, promotion explanation, plan metadata & exports.
    let diag_public = store.export_redacted_diagnostics(&public_caller).unwrap();
    let diag_admin = store.export_redacted_diagnostics(&admin_caller).unwrap();
    assert!(diag_public.space_retained_journal_bytes.is_none());
    assert!(diag_public.space_retained_pinned_bytes.is_none());
    assert!(diag_admin.space_retained_journal_bytes.is_some());

    let plan_1 = store.recovery_plan(1).unwrap();
    let combined = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        revoke_report.opaque_explanation,
        promo_1_explanation,
        diag_public.rendered_text,
        diag_admin.rendered_text,
        plan_1.source_scopes.join("\n"),
        plan_1.required_revisions.join("\n"),
    );
    for forbidden in [
        "/work/restricted",
        "secret-merger-budget",
        "rev-r1",
        "hidden_count",
        "redacted_count",
    ] {
        assert!(
            !combined.contains(forbidden),
            "revocation/diagnostics leaked restricted artifact `{forbidden}`!"
        );
    }
}

#[test]
fn scenario_c_quota_interrupted_compaction_reboot_recovery_live_files_and_manual_ops() {
    let small_journal_quota = 512usize;
    let small_pin_quota = 640usize;
    let policy = ContinuumPrivacyPolicy::new(
        "space-gamma",
        strs(&["/work/app"]),
        vec![],
        small_journal_quota,
        small_pin_quota,
        500,
    )
    .unwrap();
    let mut store = ContinuumPrivacyStore::new(policy).unwrap();

    // Unrelated live workspace files strictly outside Continuum's 3 recovery planes.
    let unrelated_a = digest_of("unrelated-design-doc-v1");
    let unrelated_b = digest_of("unrelated-notes-v3");
    store
        .register_live_file("/home/owner/design.md", "live-rev-1", unrelated_a, 4096, 10)
        .unwrap();
    store
        .register_live_file(
            "/work/unrelated/ledger.txt",
            "live-rev-2",
            unrelated_b,
            2048,
            10,
        )
        .unwrap();

    // Explicit immutable Plane 3 `audit_chain` obligation link.
    let ext_hash = valid_hex_hash("audit-chain-seq-9001");
    let ext_link_id = store
        .record_audit_obligation(
            9001,
            &ext_hash,
            AuditObligationKind::ExternalAuditLink,
            None,
            15,
        )
        .unwrap();

    // Repeated captures under small quota roll off oldest entries with explicit EvidenceGap.
    for i in 1u64..=12 {
        let outcome = store.record_capture(capture_file(
            &format!("/work/app/file_{i}.rs"),
            &format!("rev-{i}"),
            100 + i * 10,
            "iterative edit",
        ));
        assert!(matches!(outcome, CaptureOutcome::Recorded { .. }));
        assert!(store.retained_journal_bytes() <= small_journal_quota);
    }
    assert!(
        store
            .evidence_gaps()
            .iter()
            .any(|g| g.reason == GapReason::QuotaEvicted)
    );

    let interrupt_cases = [
        (
            CompactInterruptPoint::BeforeEvictingExpired,
            CompactionPhase::EvictingExpired,
            100u64,
        ),
        (
            CompactInterruptPoint::AfterEvictingExpired,
            CompactionPhase::EvictingExpired,
            200u64,
        ),
        (
            CompactInterruptPoint::AfterReleasingAbandonedPins,
            CompactionPhase::ReleasingAbandonedPins,
            300u64,
        ),
        (
            CompactInterruptPoint::AfterTrimmingQuota,
            CompactionPhase::TrimmingQuota,
            400u64,
        ),
    ];

    let caller = CallerAuthView::scoped("space-gamma", strs(&["/work/app"]));
    let mut min_audit_links = store.audit_obligation_links().len();
    let mut tick_base = 1_000u64;

    for (interrupt_pt, expected_phase, plan_base) in interrupt_cases {
        let abandoned_pid = plan_base + 1;
        let active_pid = plan_base + 2;
        let abandoned_rev = format!("rev-abandoned-{plan_base}");
        let active_rev = format!("rev-active-{plan_base}");

        // Create cancelled (abandoned-pin) plan + active plan + ephemeral cache.
        let p_ab = plan_params(
            abandoned_pid,
            "abandoned-plan",
            &["/work/app"],
            vec![pin_req(
                &abandoned_rev,
                "/work/app/old.rs",
                256,
                tick_base + 400,
            )],
            tick_base + 400,
        );
        store.create_recovery_plan(p_ab, tick_base).unwrap();
        store.cancel_plan(abandoned_pid, tick_base + 1).unwrap();
        assert!(store.abandoned_pin_count() >= 1);

        let p_act = plan_params(
            active_pid,
            "active-plan",
            &["/work/app"],
            vec![pin_req(
                &active_rev,
                "/work/app/live.rs",
                256,
                tick_base + 400,
            )],
            tick_base + 400,
        );
        store.create_recovery_plan(p_act, tick_base + 2).unwrap();
        let c_in = cache_input(
            &format!("cache-{plan_base}"),
            Some(active_pid),
            &["/work/app"],
            &[&active_rev],
            &[],
            "ephemeral preview",
            tick_base + 3,
        );
        store.put_derived_cache(c_in).unwrap();

        // Deterministically interrupt compaction at `interrupt_pt` -> promotion fails closed.
        let partial = store.compact_with_interrupt(tick_base + 50, interrupt_pt);
        assert!(
            !partial.completed
                && partial.phase == expected_phase
                && store.has_interrupted_compaction()
        );
        assert_rejected(
            &store,
            active_pid,
            &caller,
            tick_base + 51,
            CoverageLossReason::CompactionRecoveryPending,
        );

        // Simulate reboot reconciliation and assert all retention & integrity invariants.
        let recovered = store.recover_after_reboot(tick_base + 60);
        assert_eq!(
            recovered.recovered_from_interrupted_phase,
            Some(expected_phase)
        );
        assert!(recovered.derived_cache_cleared >= 1 && store.derived_cache_len() == 0);
        assert!(
            !store.has_interrupted_compaction()
                && store.compaction_phase() == CompactionPhase::Committed
        );
        assert!(recovered.compaction.completed);
        assert!(store.retained_journal_bytes() <= store.policy().max_journal_bytes);
        assert!(store.retained_pinned_bytes() <= store.policy().max_pinned_bytes);
        assert_eq!(store.abandoned_pin_count(), 0);
        assert_eq!(
            store.check_promotion(active_pid, &caller, tick_base + 65),
            PromotionCheckResult::Allowed {
                plan_id: active_pid,
                verified_revisions: 1
            }
        );

        store.complete_plan(active_pid, tick_base + 70).unwrap();
        store.compact(tick_base + 75);
        assert_eq!(store.abandoned_pin_count(), 0);

        // Plane 3 audit links stay append-only; unrelated live files stay 100% intact.
        assert!(store.audit_obligation_links().len() > min_audit_links);
        min_audit_links = store.audit_obligation_links().len();
        assert!(
            store
                .audit_obligation_links()
                .iter()
                .any(|l| l.link_id == ext_link_id && l.audit_entry_hash == ext_hash)
        );
        let live_a = store.live_file("/home/owner/design.md").unwrap();
        assert_eq!(live_a.content_digest, unrelated_a);
        assert_eq!(
            (live_a.revision_id.as_str(), live_a.size_bytes),
            ("live-rev-1", 4096)
        );
        let live_b = store.live_file("/work/unrelated/ledger.txt").unwrap();
        assert_eq!(live_b.content_digest, unrelated_b);
        assert_eq!(
            (live_b.revision_id.as_str(), live_b.size_bytes),
            ("live-rev-2", 2048)
        );

        tick_base += 1_000;
    }

    // Hard quota tightening forces active-pin eviction with explicit EvidenceGap and refusal.
    let big_plan = plan_params(
        901,
        "hard-quota-test",
        &["/work/app"],
        vec![pin_req(
            "rev-big-901",
            "/work/app/big.rs",
            500,
            tick_base + 400,
        )],
        tick_base + 400,
    );
    store.create_recovery_plan(big_plan, tick_base).unwrap();
    store.update_quotas(256, 128, tick_base + 5);
    let trim_report = store.compact(tick_base + 10);
    assert!(trim_report.completed && trim_report.quota_pins_trimmed >= 1);
    assert!(store.retained_journal_bytes() <= 256 && store.retained_pinned_bytes() <= 128);
    assert!(
        store
            .evidence_gaps()
            .iter()
            .any(|g| g.plan_id == Some(901) && g.reason == GapReason::QuotaEvicted)
    );
    assert_rejected(
        &store,
        901,
        &caller,
        tick_base + 15,
        CoverageLossReason::RequiredRevisionQuotaEvicted,
    );

    // Disable capture: manual file operations ALWAYS stay allowed while Plane 1 journaling stops.
    let audit_before_disable = store.audit_obligation_links().len();
    store.set_capture_enabled(false, tick_base + 20);
    assert!(!store.policy().capture_enabled && store.policy().independent_of_agent_memory);
    for op in [
        ManualFileOpKind::Create,
        ManualFileOpKind::Read,
        ManualFileOpKind::Write,
        ManualFileOpKind::Rename,
        ManualFileOpKind::Delete,
        ManualFileOpKind::Copy,
        ManualFileOpKind::ManualRestore,
    ] {
        assert!(execute_manual_file_op_allowed(store.policy(), op));
    }

    let journal_before = store.journal_entry_count();
    let c_req = manual_op(
        ManualFileOpKind::Create,
        "/work/app/manual.txt",
        None,
        "manual-rev-1",
        tick_base + 25,
    );
    let create_rcpt = store.execute_manual_file_op(c_req, tick_base + 25).unwrap();
    assert!(create_rcpt.allowed && create_rcpt.journal_seq.is_none());
    assert_eq!(store.journal_entry_count(), journal_before);
    assert_eq!(
        store.live_file("/work/app/manual.txt").unwrap().revision_id,
        "manual-rev-1"
    );

    let r_req = manual_op(
        ManualFileOpKind::Rename,
        "/work/app/manual.txt",
        Some("/work/app/manual_renamed.txt"),
        "manual-rev-2",
        tick_base + 26,
    );
    let rename_rcpt = store.execute_manual_file_op(r_req, tick_base + 26).unwrap();
    assert!(rename_rcpt.allowed && rename_rcpt.journal_seq.is_none());
    assert!(store.live_file("/work/app/manual.txt").is_none());
    assert_eq!(
        store
            .live_file("/work/app/manual_renamed.txt")
            .unwrap()
            .revision_id,
        "manual-rev-2"
    );

    // Plane 3 audit links grew monotonically and preserved the external link; crash gap recorded.
    assert!(store.audit_obligation_links().len() > audit_before_disable);
    assert!(
        store
            .audit_obligation_links()
            .iter()
            .any(|l| l.link_id == ext_link_id && l.audit_entry_hash == ext_hash)
    );
    assert!(
        store
            .evidence_gaps()
            .iter()
            .any(|g| g.reason == GapReason::CompactionInterrupted)
    );
}
