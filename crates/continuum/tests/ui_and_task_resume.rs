// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#358` Desktop Objective View and `#253` Opt-in SDK Task Resume &
//! Offline Project Switcher over real `RusticFs<MemoryBlockDevice>`.

use std::collections::BTreeMap;

use rustic_agent::CallerAuthView;
use rustic_continuum::fixture5::{
    DEFAULT_SEED, DEFAULT_WORKSPACE_SCOPE, FIXTURE5_SPACE_ID, build_expected_reference_map,
    build_fixture5_on_rusticfs, compute_tree_digest, read_fs_file, read_workspace_tree,
    run_smoke_test_fs, workspace_path, write_fs_file,
};
use rustic_continuum::objective_ui::{
    ContinuumCliCommand, EvidenceLabel, ObjectiveAttemptRef, ObjectiveStatus, ObjectiveSummary,
    ObjectiveUiError, ObjectiveWorkspace, ProcessSummary, RebuildController, RebuildPhase,
    SharedResourceAttribution, VerifiedOutcomeBadge, WorkspaceViewMode,
    render_continuum_cli_command, scripted_worker_handoff_example,
};
use rustic_continuum::promotion::{PromotionAuthority, PromotionJournal, PromotionOutcome};
use rustic_continuum::replay::{ExternalEffectCounter, ReplayAdapterRegistry, ReplayControl};
use rustic_continuum::task_resume::{
    AppResumeCapabilities, DocumentResumeState, DraftStorageHandle, InertTerminalLine,
    MonitorBounds, ProjectSwitchAction, ProjectSwitcher, RestoreEnvironment, RestoreIssueKind,
    TASK_RESUME_SCHEMA_VERSION, TaskResumeCheckpoint, TaskResumeError, WindowPlacement, WindowRect,
    benchmark_resume_vs_reopen, persist_checkpoints_to_fs, reload_checkpoints_from_fs,
};
use rustic_crypto::sha256;
use rustic_rusticfs::{MemoryBlockDevice, RusticFs, TreePath, TreeRef};

fn wf(fs: &mut RusticFs<MemoryBlockDevice>, p: &str, b: &[u8], t: u64) -> rustic_rusticfs::Stat {
    write_fs_file(fs, TreeRef::Live, p, b, t).unwrap()
}

fn reg_proj(sw: &mut ProjectSwitcher, id: &str, ws: &str, sp: &str, name: &str, root: &str) {
    sw.register_project(id, ws, sp, name, root).unwrap();
}

fn mk_win(
    id: &str,
    title: &str,
    r: WindowRect,
    mon: &str,
    foc: bool,
    idx: usize,
) -> WindowPlacement {
    WindowPlacement {
        window_id: id.into(),
        title: title.into(),
        rect: r,
        monitor_id: mon.into(),
        focused: foc,
        keyboard_focus_index: idx,
    }
}

#[allow(clippy::too_many_arguments)]
fn preview_op001(
    ctrl: &mut RebuildController,
    fs: &mut RusticFs<MemoryBlockDevice>,
    graph: &rustic_continuum::impact::ImpactGraph,
    trace: &rustic_continuum::fixture5::Fixture5Trace,
    plan_id: u64,
    caller: &CallerAuthView,
    reg: &ReplayAdapterRegistry,
    ext: &mut ExternalEffectCounter,
) -> rustic_continuum::objective_ui::RebuildPreviewModel {
    ctrl.preview(
        fs,
        graph,
        plan_id,
        "op_001",
        caller,
        DEFAULT_WORKSPACE_SCOPE,
        &trace.preimages,
        reg,
        ReplayControl::default(),
        ext,
    )
    .expect("preview succeeds")
    .clone()
}

fn mk_doc(
    id: &str,
    path: &str,
    st: rustic_rusticfs::Stat,
    bytes: &[u8],
    cursor: (u32, u32),
    scroll_top: u32,
    draft: Option<DraftStorageHandle>,
) -> DocumentResumeState {
    DocumentResumeState {
        doc_id: id.into(),
        canonical_path: path.into(),
        inode_hint: st.ino,
        revision: st.generation,
        content_sha256: sha256(bytes),
        cursor_line: cursor.0,
        cursor_col: cursor.1,
        selection_start: None,
        selection_end: None,
        scroll_top,
        scroll_left: 0,
        draft_handle: draft,
    }
}

#[allow(clippy::too_many_arguments)]
fn mk_cp(
    project_id: &str,
    ws_id: &str,
    space_id: &str,
    scope: &str,
    app_id: &str,
    ver: &str,
    docs: Vec<DocumentResumeState>,
    wins: Vec<WindowPlacement>,
    term: Vec<InertTerminalLine>,
    tick: u64,
    activity: &str,
) -> TaskResumeCheckpoint {
    TaskResumeCheckpoint {
        schema_version: TASK_RESUME_SCHEMA_VERSION.into(),
        checkpoint_id: 0,
        project_id: project_id.into(),
        workspace_id: ws_id.into(),
        space_id: space_id.into(),
        workspace_scope: scope.into(),
        app_id: app_id.into(),
        compatible_app_version: ver.into(),
        capabilities: AppResumeCapabilities::full_editor(app_id, ver),
        documents: docs,
        windows: wins,
        terminal_history: term,
        saved_tick: tick,
        last_activity: activity.into(),
        changes_since_leaving: Vec::new(),
        stale_evidence_flags: Vec::new(),
        blockers: Vec::new(),
        opt_in_confirmed: true,
    }
}

fn fixture5_caller() -> CallerAuthView {
    CallerAuthView::scoped(FIXTURE5_SPACE_ID, vec![DEFAULT_WORKSPACE_SCOPE.to_string()])
}

#[test]
fn fixture5_keyboard_api_workflow_matches_cli_zero_live_writes_and_exact_apply() {
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("build fixture5");
    assert!(!trace.live_broken_smoke.passed && trace.revived_grants_after_reboot == 0);

    let caller = fixture5_caller();
    let graph = trace.build_impact_graph().expect("impact graph");
    let live_before_digest = compute_tree_digest(
        &read_workspace_tree(&fs, TreeRef::Live, DEFAULT_WORKSPACE_SCOPE).unwrap(),
    );

    let mut ws = ObjectiveWorkspace::new(FIXTURE5_SPACE_ID);
    ws.register_process(ProcessSummary {
        pid: 42,
        name: "context-srv".into(),
        state: "running".into(),
        space_id: FIXTURE5_SPACE_ID.into(),
        scope: DEFAULT_WORKSPACE_SCOPE.into(),
    });
    ws.register_objective(ObjectiveSummary {
        objective_id: "intent_001".into(),
        space_id: FIXTURE5_SPACE_ID.into(),
        project_id: "proj_fixture5".into(),
        title: "Keep compatible dependency A and fresh docs bundle".into(),
        owner: "operator_alice".into(),
        status: ObjectiveStatus::Running,
        blockers: vec!["dist/bundle.txt built from incompatible dep B".into()],
        attempts: vec![ObjectiveAttemptRef {
            attempt_id: "att_001".into(),
            worker: "agent_worker_1".into(),
            status: "completed".into(),
            started_tick: 10,
            grant_id: 7001,
        }],
        workers: vec!["agent_worker_1".into(), "agent_worker_2".into()],
        authorized_scopes: vec![DEFAULT_WORKSPACE_SCOPE.into()],
        shared_resources: Vec::new(),
        verified_outcomes: vec![VerifiedOutcomeBadge {
            receipt_id: 1,
            label: "Live smoke test failed on dep B".into(),
            passed: false,
            evidence_label: EvidenceLabel::Observed,
        }],
        active_worker_leases: 1,
        redacted: false,
    })
    .unwrap();
    ws.ingest_operations("proj_fixture5", &trace.operations);

    // Pure keyboard view-mode toggle preserves existing Process view alongside Objective view.
    assert_eq!(ws.toggle_view_mode(), WorkspaceViewMode::Process);
    assert_eq!(ws.list_processes(&caller).len(), 1);
    assert_eq!(ws.toggle_view_mode(), WorkspaceViewMode::Objective);

    // Keyboard search & index navigation with zero mouse and zero model.
    let timeline = ws.search_timeline(Some("proj_fixture5"), "deps.toml", &caller, false);
    assert!(!timeline.is_empty());
    assert_eq!(ws.nav.selected_index, 0);
    assert_eq!(timeline[0].entry_id, "op_001");
    assert_eq!(timeline[0].evidence_label, EvidenceLabel::Observed);
    let all_timeline = ws.search_timeline(Some("proj_fixture5"), "", &caller, false);
    assert_eq!(all_timeline.len(), 6);
    assert_eq!(ws.nav.move_by(2), 2);
    assert_eq!(all_timeline[ws.nav.selected_index].entry_id, "op_003");

    // Preview "Rebuild without op_001" — strictly 0 live writes.
    let registry = ReplayAdapterRegistry::with_builtin_adapters();
    let mut ext_counter = ExternalEffectCounter::new();
    let mut controller = RebuildController::new();
    let preview = preview_op001(
        &mut controller,
        &mut fs,
        &graph,
        &trace,
        101,
        &caller,
        &registry,
        &mut ext_counter,
    );

    assert_eq!(preview.live_writes_during_preview, 0);
    assert!(!preview.live_test_result.passed && preview.candidate_test_result.passed);
    assert!(preview.auto_promotable && preview.conflicts.is_empty());
    assert!(!preview.preserved_work.is_empty() && !preview.regenerated_outputs.is_empty());
    assert_eq!(ext_counter.preview_dispatches(), 0);
    let dig_after = compute_tree_digest(
        &read_workspace_tree(&fs, TreeRef::Live, DEFAULT_WORKSPACE_SCOPE).unwrap(),
    );
    assert_eq!(dig_after, live_before_digest);

    // Verify CLI parity output across list, inspect, impact, preview, compare.
    let mut cli = |cmd: ContinuumCliCommand| {
        render_continuum_cli_command(
            &cmd,
            &mut ws,
            &caller,
            controller.active_plan(),
            controller.active_preview(),
        )
    };
    let cli_list = cli(ContinuumCliCommand::List);
    assert!(cli_list.contains("continuum list") && cli_list.contains("[OBSERVED]"));
    let cli_inspect = cli(ContinuumCliCommand::Inspect {
        objective_id: "intent_001".into(),
    });
    assert!(cli_inspect.contains("op_001") && cli_inspect.contains("[OBSERVED]"));
    let cli_impact = cli(ContinuumCliCommand::Impact {
        target_op_id: "op_001".into(),
    });
    assert!(cli_impact.contains("live_writes=0") && cli_impact.contains("recompute"));
    let cli_preview = cli(ContinuumCliCommand::Preview {
        target_op_id: "op_001".into(),
    });
    assert!(cli_preview.contains("live_writes=0") && cli_preview.contains("candidate_smoke=true"));

    // Discard reclaims disposable CoW branch with 0 live writes.
    let _discarded_branch = controller.discard(&mut fs).expect("discard preview");
    let cli_discard = render_continuum_cli_command(
        &ContinuumCliCommand::Discard,
        &mut ws,
        &caller,
        controller.active_plan(),
        controller.active_preview(),
    );
    assert!(cli_discard.contains("phase=discarded") && cli_discard.contains("live_writes=0"));
    let dig_disc = compute_tree_digest(
        &read_workspace_tree(&fs, TreeRef::Live, DEFAULT_WORKSPACE_SCOPE).unwrap(),
    );
    assert_eq!(dig_disc, live_before_digest);

    // Re-preview and test Apply gating: non-hardware and wrong digest MUST fail closed.
    let preview2 = preview_op001(
        &mut controller,
        &mut fs,
        &graph,
        &trace,
        102,
        &caller,
        &registry,
        &mut ext_counter,
    );
    let mut journal = PromotionJournal::new();
    let mut non_hw_auth = PromotionAuthority::hardware_confirmed(caller.clone());
    non_hw_auth.hardware_confirmed = false;
    assert_eq!(
        controller.apply(
            &mut fs,
            &mut journal,
            &non_hw_auth,
            preview2.approval_digest,
            1,
            1,
            "apply-no-hw",
            2_000,
            5_000
        ),
        Err(ObjectiveUiError::HardwareConfirmationRequired)
    );
    let hw_auth = PromotionAuthority::hardware_confirmed(caller.clone());
    assert_eq!(
        controller.apply(
            &mut fs,
            &mut journal,
            &hw_auth,
            [0xAA; 32],
            2,
            1,
            "apply-bad-digest",
            2_001,
            5_000
        ),
        Err(ObjectiveUiError::ApprovalDigestMismatch)
    );
    let outcome = controller
        .apply(
            &mut fs,
            &mut journal,
            &hw_auth,
            preview2.approval_digest,
            3,
            1,
            "apply-exact-ok",
            2_002,
            5_000,
        )
        .expect("exact apply succeeds");
    assert!(matches!(outcome, PromotionOutcome::Committed { .. }));
    assert_eq!(
        controller.active_preview().unwrap().phase,
        RebuildPhase::Applied
    );

    let live_final = read_workspace_tree(&fs, TreeRef::Live, DEFAULT_WORKSPACE_SCOPE).unwrap();
    let expected = build_expected_reference_map(DEFAULT_SEED).unwrap();
    assert_eq!(live_final, expected);
    assert!(
        run_smoke_test_fs(&fs, TreeRef::Live, DEFAULT_WORKSPACE_SCOPE)
            .unwrap()
            .passed
    );
    fs.fsck().expect("fsck clean after apply");

    // Scripted authorized worker handoff requires explicit human reauthorization.
    assert_eq!(
        scripted_worker_handoff_example(
            &mut ws,
            "intent_001",
            "agent_worker_1",
            "verifier_worker_3",
            901,
            false,
            &caller,
            2_100,
        ),
        Err(ObjectiveUiError::ReauthorizationRequired)
    );
    let transcript = scripted_worker_handoff_example(
        &mut ws,
        "intent_001",
        "agent_worker_1",
        "verifier_worker_3",
        901,
        true,
        &caller,
        2_101,
    )
    .expect("authorized handoff succeeds");
    assert_eq!(transcript.revived_grants, 0);
    assert_eq!(transcript.replacement.new_worker, "verifier_worker_3");
    assert!(
        transcript
            .cli_lines
            .iter()
            .any(|l| l.contains("revived_grants=0"))
    );
}

#[test]
fn live_workspace_mutation_while_comparison_open_marks_stale_and_refuses_apply() {
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("build fixture5");
    let caller = fixture5_caller();
    let graph = trace.build_impact_graph().expect("impact graph");
    let registry = ReplayAdapterRegistry::with_builtin_adapters();
    let mut ext_counter = ExternalEffectCounter::new();
    let mut controller = RebuildController::new();

    let preview = preview_op001(
        &mut controller,
        &mut fs,
        &graph,
        &trace,
        201,
        &caller,
        &registry,
        &mut ext_counter,
    );
    assert!(!preview.stale);

    // Concurrent human edits a live file while the comparison window is open!
    let live_notes_path = workspace_path(DEFAULT_WORKSPACE_SCOPE, "docs/notes.md");
    let concurrent_content = b"# Working Notes\nLive edit made while comparison was open!\n";
    write_fs_file(
        &mut fs,
        TreeRef::Live,
        &live_notes_path,
        concurrent_content,
        1_500,
    )
    .expect("concurrent live edit");

    let drifted = controller
        .check_workspace_drift(&fs)
        .expect("drift check runs");
    assert!(drifted);
    let stale_preview = controller.active_preview().unwrap();
    assert!(stale_preview.stale);
    assert_eq!(stale_preview.phase, RebuildPhase::StaleNeedsFreshReview);
    let reason = stale_preview.stale_reason.as_deref().unwrap_or("");
    assert!(reason.contains("docs/notes.md"));
    assert!(reason.contains("fresh review"));

    // Attempting Apply with the old approval digest MUST fail closed and preserve the live edit!
    let mut journal = PromotionJournal::new();
    let auth = PromotionAuthority::hardware_confirmed(caller);
    let err = controller
        .apply(
            &mut fs,
            &mut journal,
            &auth,
            preview.approval_digest,
            10,
            1,
            "apply-after-drift",
            2_000,
            5_000,
        )
        .expect_err("stale apply must be rejected");
    assert!(matches!(
        err,
        ObjectiveUiError::ComparisonStaleNeedsFreshReview(_)
    ));
    assert_eq!(
        read_fs_file(&fs, TreeRef::Live, &live_notes_path).unwrap(),
        concurrent_content
    );
}

#[test]
fn stopping_shared_resource_goal_preserves_sibling_and_space_switch_redacts_completely() {
    let mut ws = ObjectiveWorkspace::new("space_secret_alpha");
    let secret_path = "/workspace/classified_project/plan_x99.md";
    let shared_path = "/workspace/shared/config_shared.toml";

    ws.register_objective(ObjectiveSummary {
        objective_id: "obj_alpha_1".into(),
        space_id: "space_secret_alpha".into(),
        project_id: "proj_classified".into(),
        title: "Project-Aurora-Secret-Deploy".into(),
        owner: "alice_ops".into(),
        status: ObjectiveStatus::Running,
        blockers: Vec::new(),
        attempts: Vec::new(),
        workers: vec!["worker_alpha_1".into()],
        authorized_scopes: vec![
            "/workspace/classified_project".into(),
            "/workspace/shared".into(),
        ],
        shared_resources: vec![SharedResourceAttribution {
            resource_path: shared_path.into(),
            shared_with_objectives: vec!["obj_alpha_sibling".into()],
            isolation_boundary: "cow-branch-shared-ro".into(),
        }],
        verified_outcomes: Vec::new(),
        active_worker_leases: 2,
        redacted: false,
    })
    .unwrap();

    ws.register_objective(ObjectiveSummary {
        objective_id: "obj_alpha_sibling".into(),
        space_id: "space_secret_alpha".into(),
        project_id: "proj_sibling".into(),
        title: "Sibling-Goal-Using-Shared-Config".into(),
        owner: "bob_eng".into(),
        status: ObjectiveStatus::Running,
        blockers: Vec::new(),
        attempts: Vec::new(),
        workers: vec!["worker_sib_2".into()],
        authorized_scopes: vec!["/workspace/shared".into()],
        shared_resources: vec![SharedResourceAttribution {
            resource_path: shared_path.into(),
            shared_with_objectives: vec!["obj_alpha_1".into()],
            isolation_boundary: "cow-branch-shared-ro".into(),
        }],
        verified_outcomes: Vec::new(),
        active_worker_leases: 1,
        redacted: false,
    })
    .unwrap();

    ws.push_timeline_entry(rustic_continuum::objective_ui::TimelineEntry {
        index: 0,
        entry_id: "op_secret_99".into(),
        seq: 1,
        space_id: "space_secret_alpha".into(),
        project_id: "proj_classified".into(),
        objective_id: Some("obj_alpha_1".into()),
        actor: "alice_ops".into(),
        action_kind: "secret_edit".into(),
        evidence_label: EvidenceLabel::Observed,
        affected_paths: vec![secret_path.into()],
        explanation: "Updated secret_db_cluster_77 credentials plan in plan_x99.md".into(),
        redacted: false,
    });

    // 1. Stop obj_alpha_1 sharing /workspace/shared/config_shared.toml with obj_alpha_sibling.
    let alpha_caller = CallerAuthView::scoped(
        "space_secret_alpha",
        vec![
            "/workspace/classified_project".into(),
            "/workspace/shared".into(),
        ],
    );
    let stop_rep = ws
        .stop("obj_alpha_1", "user halted primary goal", &alpha_caller)
        .expect("stop authorized");
    assert_eq!(stop_rep.stopped_objective_id, "obj_alpha_1");
    assert_eq!(stop_rep.revoked_worker_leases, 2);
    assert!(
        stop_rep
            .preserved_shared_resources
            .contains(&shared_path.to_string())
    );
    assert!(
        stop_rep
            .unaffected_sibling_objectives
            .contains(&"obj_alpha_sibling".to_string())
    );

    // Verify sibling goal remained Running with its worker lease completely intact.
    let sib = ws
        .inspect_objective("obj_alpha_sibling", &alpha_caller)
        .unwrap();
    assert_eq!(sib.status, ObjectiveStatus::Running);
    assert_eq!(sib.active_worker_leases, 1);
    assert_eq!(sib.workers, vec!["worker_sib_2".to_string()]);

    // 2. Switch space to public beta and verify ZERO protected strings leak anywhere!
    ws.switch_space("space_public_beta");
    let beta_caller = CallerAuthView::scoped("space_public_beta", vec!["/workspace/public".into()]);

    let objs_after_switch = ws.list_objectives(&beta_caller, true);
    assert_eq!(objs_after_switch.len(), 2);
    assert!(objs_after_switch.iter().all(|o| o.redacted));

    // Search oracle test: searching for protected strings returns 0 matches!
    assert!(
        ws.search_timeline(None, "plan_x99", &beta_caller, true)
            .is_empty()
    );
    assert!(
        ws.search_timeline(None, "secret_db_cluster_77", &beta_caller, true)
            .is_empty()
    );

    let redacted_timeline = ws.search_timeline(None, "", &beta_caller, true);
    assert_eq!(redacted_timeline.len(), 1);
    assert_eq!(
        redacted_timeline[0].evidence_label,
        EvidenceLabel::Unavailable
    );
    assert!(redacted_timeline[0].redacted);

    let cli_list = render_continuum_cli_command(
        &ContinuumCliCommand::List,
        &mut ws,
        &beta_caller,
        None,
        None,
    );
    let cli_inspect = render_continuum_cli_command(
        &ContinuumCliCommand::Inspect {
            objective_id: "obj_alpha_1".into(),
        },
        &mut ws,
        &beta_caller,
        None,
        None,
    );
    let combined = format!(
        "{cli_list}\n{cli_inspect}\n{:?}\n{:?}",
        objs_after_switch, redacted_timeline
    );
    for forbidden in [
        "classified_project",
        "plan_x99",
        "Project-Aurora-Secret-Deploy",
        "alice_ops",
        "secret_db_cluster_77",
        "obj_alpha_1",
        "config_shared.toml",
        "space_secret_alpha",
        "worker_sib_2",
    ] {
        assert!(
            !combined.contains(forbidden),
            "LEAK DETECTED after space switch: '{forbidden}' appeared in:\n{combined}"
        );
    }
    assert!(combined.contains("[UNAVAILABLE]"));
}

#[test]
fn two_projects_same_filenames_offline_reboot_recovery_preserves_concurrent_human_edit() {
    let dev = MemoryBlockDevice::new(512);
    let mut fs = RusticFs::format(dev, 512).expect("format");
    fs.mkdir("/projects", 1).unwrap();
    fs.mkdir("/projects/alpha", 2).unwrap();
    fs.mkdir("/projects/beta", 3).unwrap();

    let alpha_readme = b"# Alpha README\nAlpha line 2\nAlpha target line 3\n";
    let alpha_notes = b"# Alpha Notes\nOriginal alpha note before reboot\n";
    let beta_readme = b"# Beta README\nBeta line 2\nBeta different line 3\n";
    let beta_notes = b"# Beta Notes\nOriginal beta note before reboot\n";

    let st_a_rm = wf(&mut fs, "/projects/alpha/README.md", alpha_readme, 10);
    let st_a_nt = wf(&mut fs, "/projects/alpha/notes.md", alpha_notes, 11);
    let st_b_rm = wf(&mut fs, "/projects/beta/README.md", beta_readme, 12);
    let st_b_nt = wf(&mut fs, "/projects/beta/notes.md", beta_notes, 13);

    let mut switcher = ProjectSwitcher::new();
    reg_proj(
        &mut switcher,
        "proj_alpha",
        "ws_1",
        "space_dev",
        "Alpha App",
        "/projects/alpha",
    );
    reg_proj(
        &mut switcher,
        "proj_beta",
        "ws_1",
        "space_dev",
        "Beta App",
        "/projects/beta",
    );

    let editor_caps = AppResumeCapabilities::full_editor("rustic-editor", "1.2.0");

    // Verify opt-in enforcement and executable terminal history rejection.
    let mut bad_cp = mk_cp(
        "proj_alpha",
        "ws_1",
        "space_dev",
        "/projects/alpha",
        "rustic-editor",
        "1.2.0",
        Vec::new(),
        Vec::new(),
        vec![InertTerminalLine {
            command_text: "echo hi".into(),
            cwd: "/projects/alpha".into(),
            exit_code: 0,
            recorded_tick: 15,
            executable: true,
        }],
        20,
        "Editing alpha",
    );
    bad_cp.opt_in_confirmed = false;
    assert_eq!(
        switcher.record_checkpoint(bad_cp.clone()),
        Err(TaskResumeError::OptInRequired)
    );
    bad_cp.opt_in_confirmed = true;
    assert_eq!(
        switcher.record_checkpoint(bad_cp),
        Err(TaskResumeError::ExecutableTerminalHistoryForbidden)
    );

    // Record valid opt-in checkpoints for both projects with identical filenames README.md / notes.md.
    let alpha_draft = DraftStorageHandle {
        handle_id: "draft_alpha_readme_1".into(),
        app_id: "rustic-editor".into(),
        owner_project_id: "proj_alpha".into(),
        storage_path: "/projects/alpha/.drafts/readme.draft".into(),
        draft_sha256: sha256(b"unsaved alpha draft bytes"),
        saved_tick: 25,
        byte_len: 25,
        protected: true,
    };
    let mut alpha_rm_doc = mk_doc(
        "alpha_readme_doc",
        "/projects/alpha/README.md",
        st_a_rm,
        alpha_readme,
        (3, 14),
        2,
        Some(alpha_draft.clone()),
    );
    alpha_rm_doc.selection_start = Some((3, 0));
    alpha_rm_doc.selection_end = Some((3, 14));
    let mut alpha_cp = mk_cp(
        "proj_alpha",
        "ws_1",
        "space_dev",
        "/projects/alpha",
        "rustic-editor",
        "1.2.0",
        vec![
            alpha_rm_doc,
            mk_doc(
                "alpha_notes_doc",
                "/projects/alpha/notes.md",
                st_a_nt,
                alpha_notes,
                (2, 8),
                0,
                None,
            ),
        ],
        vec![mk_win(
            "win_alpha_1",
            "Alpha - README.md",
            WindowRect::new(40, 40, 800, 600),
            "eDP-1",
            true,
            0,
        )],
        vec![InertTerminalLine::new(
            "cargo test --workspace",
            "/projects/alpha",
            0,
            24,
        )],
        25,
        "Editing Alpha README.md line 3",
    );
    alpha_cp
        .changes_since_leaving
        .push("notes.md edited offline".into());
    alpha_cp
        .stale_evidence_flags
        .push("old_smoke_receipt_stale".into());
    switcher.record_checkpoint(alpha_cp).unwrap();

    switcher
        .record_checkpoint(mk_cp(
            "proj_beta",
            "ws_1",
            "space_dev",
            "/projects/beta",
            "rustic-editor",
            "1.2.0",
            vec![
                mk_doc(
                    "beta_readme_doc",
                    "/projects/beta/README.md",
                    st_b_rm,
                    beta_readme,
                    (99, 5),
                    40,
                    None,
                ),
                mk_doc(
                    "beta_notes_doc",
                    "/projects/beta/notes.md",
                    st_b_nt,
                    beta_notes,
                    (12, 1),
                    5,
                    None,
                ),
            ],
            vec![mk_win(
                "win_beta_1",
                "Beta - README.md",
                WindowRect::new(100, 100, 700, 500),
                "eDP-1",
                true,
                0,
            )],
            Vec::new(),
            26,
            "Editing Beta README.md line 99",
        ))
        .unwrap();

    // Persist checkpoints to ordinary RusticFS file & simulate full offline reboot (sync + unmount + remount).
    let persist_path = "/var/agents/continuum/task_resume/checkpoints.meta";
    persist_checkpoints_to_fs(&mut fs, persist_path, switcher.all_checkpoints(), 30).unwrap();
    fs.sync().unwrap();
    let dev = fs.into_device();
    let mut fs = RusticFs::mount(dev).expect("remount after offline reboot");
    fs.fsck().expect("fsck clean after reboot");

    // Concurrent human edit to /projects/alpha/notes.md occurs after reboot BEFORE restoring!
    let human_edit_notes = b"# Alpha Notes\nConcurrent human edit that MUST be preserved!\n";
    wf(&mut fs, "/projects/alpha/notes.md", human_edit_notes, 50);

    // Reload switcher from disk into fresh post-reboot runtime.
    let reloaded_cps = reload_checkpoints_from_fs(&fs, persist_path).unwrap();
    let mut post_reboot = ProjectSwitcher::new();
    reg_proj(
        &mut post_reboot,
        "proj_alpha",
        "ws_1",
        "space_dev",
        "Alpha App",
        "/projects/alpha",
    );
    reg_proj(
        &mut post_reboot,
        "proj_beta",
        "ws_1",
        "space_dev",
        "Beta App",
        "/projects/beta",
    );
    for cp in reloaded_cps {
        post_reboot.record_checkpoint(cp).unwrap();
    }

    let caller = CallerAuthView::scoped("space_dev", vec!["/projects".into()]);
    let cards = post_reboot.list_cards(&caller);
    assert_eq!(cards.len(), 2);
    for act in [
        ProjectSwitchAction::Resume,
        ProjectSwitchAction::Review,
        ProjectSwitchAction::Dismiss,
    ] {
        assert!(cards[0].available_actions.contains(&act));
    }

    let mut env = RestoreEnvironment::default();
    env.installed_adapters
        .insert("rustic-editor".into(), editor_caps);
    env.monitors.push(MonitorBounds {
        monitor_id: "eDP-1".into(),
        rect: WindowRect::new(0, 0, 1280, 720),
        is_primary: true,
    });

    let plan = post_reboot
        .plan_staged_restore("proj_alpha", &caller, &fs, &env)
        .expect("staged restore plan");
    assert_eq!(plan.executed_commands_on_restore, 0);
    assert_eq!(plan.revived_grants, 0);
    assert_eq!(plan.restarted_agent_processes, 0);
    assert_eq!(plan.inert_terminal_lines.len(), 1);
    assert!(!plan.inert_terminal_lines[0].executable);

    // Exact cursor, selection, scroll, and draft recovered for Alpha README.md (zero Beta collision).
    let restored_readme = plan
        .restored_documents
        .iter()
        .find(|d| d.doc_id == "alpha_readme_doc")
        .expect("alpha readme restored");
    assert_eq!(restored_readme.resolved_path, "/projects/alpha/README.md");
    assert_eq!(
        (restored_readme.cursor_line, restored_readme.cursor_col),
        (3, 14)
    );
    assert_eq!(restored_readme.selection_start, Some((3, 0)));
    assert_eq!(restored_readme.scroll_top, 2);
    assert_eq!(
        restored_readme
            .draft_handle
            .as_ref()
            .map(|h| h.handle_id.as_str()),
        Some(alpha_draft.handle_id.as_str())
    );

    // Concurrent human edit on alpha/notes.md is preserved and surfaced via DraftConflictPreview.
    assert_eq!(plan.conflict_previews.len(), 1);
    assert_eq!(plan.conflict_previews[0].path, "/projects/alpha/notes.md");
    assert!(plan.conflict_previews[0].preserved_live_edit);
    assert_eq!(
        read_fs_file(&fs, TreeRef::Live, "/projects/alpha/notes.md").unwrap(),
        human_edit_notes
    );

    let exec = post_reboot.execute_staged_restore(&plan).unwrap();
    assert_eq!(exec.revived_grants, 0);
    assert_eq!(exec.restarted_agent_processes, 0);
    assert_eq!(exec.executed_commands_on_restore, 0);
}

#[test]
fn missing_adapter_monitor_layout_change_rename_duplicate_free_retry_opt_out_and_handoff() {
    let dev = MemoryBlockDevice::new(512);
    let mut fs = RusticFs::format(dev, 512).expect("format");
    fs.mkdir("/work", 1).unwrap();
    fs.mkdir("/work/proj", 2).unwrap();
    fs.mkdir("/work/proj/docs", 3).unwrap();

    let draft_bytes = b"Initial design draft\n";
    let st_draft = wf(&mut fs, "/work/proj/docs/draft.md", draft_bytes, 10);

    let mut switcher = ProjectSwitcher::new();
    reg_proj(
        &mut switcher,
        "proj_multi",
        "ws_2",
        "space_work",
        "Multi App",
        "/work/proj",
    );

    let editor_caps = AppResumeCapabilities::full_editor("rustic-editor", "1.1.0");
    switcher
        .record_checkpoint(mk_cp(
            "proj_multi",
            "ws_2",
            "space_work",
            "/work/proj",
            "rustic-editor",
            "1.1.0",
            vec![mk_doc(
                "doc_design_1",
                "/work/proj/docs/draft.md",
                st_draft,
                draft_bytes,
                (1, 7),
                0,
                None,
            )],
            vec![mk_win(
                "win_editor_offscreen",
                "Editor Offscreen",
                WindowRect::new(2400, 900, 1400, 900),
                "DP-2",
                true,
                0,
            )],
            vec![InertTerminalLine::new(
                "curl https://example.invalid/submit",
                "/work/proj",
                0,
                12,
            )],
            15,
            "Drafting architecture",
        ))
        .unwrap();

    switcher
        .record_checkpoint(mk_cp(
            "proj_multi",
            "ws_2",
            "space_work",
            "/work/proj",
            "diagram-studio",
            "2.0.0",
            Vec::new(),
            vec![mk_win(
                "win_diag_1",
                "Diagram Canvas",
                WindowRect::new(100, 100, 600, 400),
                "eDP-1",
                false,
                1,
            )],
            Vec::new(),
            16,
            "Drawing topology",
        ))
        .unwrap();

    // Rename file on real RusticFS while keeping same inode!
    fs.rename(
        TreePath::new(TreeRef::Live, "/work/proj/docs/draft.md"),
        "/work/proj/docs/draft_renamed.md",
        20,
    )
    .expect("rename on RusticFS");

    // Environment removes `diagram-studio` adapter AND shrinks desktop to single 1024x600 monitor!
    let small_monitor = WindowRect::new(0, 0, 1024, 600);
    let env = RestoreEnvironment {
        installed_adapters: BTreeMap::from([("rustic-editor".into(), editor_caps)]),
        monitors: vec![MonitorBounds {
            monitor_id: "eDP-1".into(),
            rect: small_monitor,
            is_primary: true,
        }],
        newer_draft_ticks: BTreeMap::new(),
    };

    let caller = CallerAuthView::scoped("space_work", vec!["/work/proj".into()]);
    let plan = switcher
        .plan_staged_restore("proj_multi", &caller, &fs, &env)
        .expect("partial staged restore plan");

    assert!(plan.partial_restore);
    assert!(plan.all_windows_keyboard_reachable);
    assert_eq!(plan.revived_grants, 0);
    assert_eq!(plan.restarted_agent_processes, 0);
    assert_eq!(plan.executed_commands_on_restore, 0);

    // Missing adapter explicitly identified.
    assert!(plan.issues.iter().any(|i| matches!(
        i,
        RestoreIssueKind::MissingAppAdapter { app_id, .. } if app_id == "diagram-studio"
    )));
    assert!(
        plan.missing_app_states
            .iter()
            .any(|s| s.contains("diagram-studio"))
    );

    // Moved/renamed file resolved via inode_hint.
    assert!(plan.issues.iter().any(|i| matches!(
        i,
        RestoreIssueKind::FileMovedOrRenamed { new_path, .. } if new_path == "/work/proj/docs/draft_renamed.md"
    )));
    assert_eq!(plan.restored_documents.len(), 1);
    assert!(plan.restored_documents[0].moved);

    // Offscreen window clamped inside 1024x600 so it remains 100% keyboard-reachable!
    assert_eq!(plan.restored_windows.len(), 1);
    let win = &plan.restored_windows[0];
    assert!(win.relocated && win.keyboard_reachable && win.rect.fits_inside(small_monitor));
    assert_eq!(win.monitor_id, "eDP-1");

    // Execute + duplicate-free retry.
    let first = switcher.execute_staged_restore(&plan).unwrap();
    assert_eq!(first.newly_opened_windows.len(), 1);
    assert_eq!(first.newly_restored_docs.len(), 1);
    assert_eq!(
        first.duplicate_count + first.executed_commands_on_restore,
        0
    );
    assert_eq!(first.revived_grants + first.restarted_agent_processes, 0);

    let retry = switcher.execute_staged_restore(&plan).unwrap();
    assert!(retry.newly_opened_windows.is_empty() && retry.newly_restored_docs.is_empty());
    assert_eq!(retry.skipped_duplicate_windows, ["win_editor_offscreen"]);
    assert_eq!(retry.skipped_duplicate_docs, ["doc_design_1"]);
    assert_eq!(retry.duplicate_count, 0);

    // Benchmark proves faster time-to-first-correct-edit than reopening apps alone.
    let bench = benchmark_resume_vs_reopen("proj_multi", &plan);
    assert!(bench.task_resume_ms < bench.reopen_apps_only_ms && bench.time_saved_ms > 0);
    assert!(bench.first_correct_edit_ready);

    // Locked project cleanly refuses mutating restore.
    switcher.set_project_locked("proj_multi", true).unwrap();
    let locked_plan = switcher
        .plan_staged_restore("proj_multi", &caller, &fs, &env)
        .unwrap();
    assert!(locked_plan.blocked_by_lock);
    assert_eq!(
        switcher.execute_staged_restore(&locked_plan),
        Err(TaskResumeError::ProjectLocked)
    );

    // Scoped handoff strictly requires explicit human request.
    let sc = [String::from("/work/proj/docs")];
    assert_eq!(
        switcher.request_scoped_handoff("proj_multi", "worker_review", &sc, &caller, false, 100),
        Err(TaskResumeError::ExplicitHumanRequestRequired)
    );
    let handoff = switcher
        .request_scoped_handoff("proj_multi", "worker_review", &sc, &caller, true, 101)
        .expect("human-requested handoff");
    assert_eq!(
        (handoff.revived_grants, handoff.restarted_agent_processes),
        (0, 0)
    );
    assert!(handoff.requires_fresh_authorization);

    // Per-app & per-project opt-out immediately deletes checkpoints and blocks future capture.
    let app_opt = switcher.opt_out_app("diagram-studio").unwrap();
    assert_eq!(app_opt.deleted_checkpoints, 1);
    assert!(app_opt.excluded_future_capture);
    let proj_opt = switcher.opt_out_project("proj_multi").unwrap();
    assert_eq!(proj_opt.deleted_checkpoints, 1);
    assert!(switcher.project_checkpoints("proj_multi").is_empty());
}
