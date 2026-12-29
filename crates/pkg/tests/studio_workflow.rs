// SPDX-License-Identifier: Apache-2.0
//! Tier-1 integration acceptance tests for Wave 5 / M139 (`#286` RusticOS Studio)
//! in `rustic-pkg`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rustic_crypto::curve25519::ed25519_public_from_seed;
use rustic_pkg::{
    ActionInvocation, AiAssistScope, BuildOptions, CUSTOM_LOGIC_END_MARKER,
    CUSTOM_LOGIC_START_MARKER, CallerContext, DisposableSandboxData, DistributionChannel,
    EffectClass, HOST_ASSISTED_PROVES_SELF_HOSTING, HostActivationContext, LayoutWidget, PackageV2,
    PkgError, ProjectTemplateConfig, Rect, STUDIO_SCHEMA, SelectedFileRange, SelfHostingStage,
    StudioError, StudioWorkspace, ToolchainAvailability, ToolchainMatrix, VisualLayoutEditor,
    compare_offline_vs_ai_exports, compile_project, export_signed_rpkg_v2,
    extract_custom_logic_block, run_isolated_preview, validate_activation, validate_dna,
};

const STUDIO_SIGNING_SEED: [u8; 32] = [0x5A; 32];
const UNTRUSTED_SEED: [u8; 32] = [0xA5; 32];

#[test]
fn acceptance_1_clean_workspace_build_permission_preview_and_isolated_disposable_sandbox() {
    let mut workspace = StudioWorkspace::new();
    assert_eq!(workspace.schema_version, STUDIO_SCHEMA);
    assert!(workspace.projects.is_empty());

    let mut cfg = ProjectTemplateConfig::accessible_sample("invoice-studio", "Invoice Studio");
    cfg.primary_action_id = String::from("normalize_invoice");
    let created = workspace
        .create_project(cfg)
        .expect("sample accessible Studio project should initialize cleanly");
    assert_eq!(created.app_id, "invoice-studio");
    assert!(!created.ai_scope.ai_enabled);
    assert!(!created.ai_scope.network_enabled);
    assert_eq!(created.external_requests, 0);

    // Inspect generated typed action descriptors and advisory ADR-0002 permission preview.
    let actions = workspace
        .action_descriptors("invoice-studio")
        .expect("action descriptors should be readable");
    assert_eq!(actions.len(), 2);
    let primary = actions
        .iter()
        .find(|a| a.id == "normalize_invoice")
        .expect("primary typed action must be present");
    assert_eq!(primary.effect_class, EffectClass::LocalWrite);
    assert_eq!(primary.schema_version, 1);
    assert!(
        primary
            .params
            .iter()
            .any(|p| p.name == "input" && p.required)
    );

    let preview = workspace
        .permission_preview("invoice-studio")
        .expect("permission preview should be readable");
    assert!(!preview.grants_runtime_authority);
    assert!(preview.requires_explicit_adr0002_grant);
    assert_eq!(preview.entries.len(), 1);
    assert_eq!(preview.entries[0].resource, "/home/user/invoice-studio");
    assert_eq!(preview.entries[0].action_mask, "read|write");
    assert!(preview.entries[0].advisory_only);

    // Compile cleanly offline with zero AI and zero network requests.
    let project = workspace.project("invoice-studio").unwrap();
    let build = compile_project(
        project,
        &workspace.toolchain,
        &BuildOptions::offline_no_ai(),
    );
    assert!(
        build.ok,
        "clean project must build with zero diagnostics: {:?}",
        build.diagnostics
    );
    assert!(build.diagnostics.is_empty());
    let artifact = build.artifact.expect("clean build must yield artifact");
    assert_eq!(artifact.external_requests, 0);

    // Run in isolated disposable sandbox with live OS digest anchor.
    let live_os_state = b"live-os-root-state-v1-immutable";
    let sandbox = DisposableSandboxData::new("sbx-001", live_os_state)
        .with_file("/tmp/disposable/invoice.txt", "INV-2026-042");

    let mut params = BTreeMap::new();
    params.insert(String::from("input"), String::from("INV-2026-042"));
    params.insert(String::from("dry_preview"), String::from("false"));
    let invocation = ActionInvocation {
        action_id: String::from("normalize_invoice"),
        params,
    };

    // Authorized caller succeeds strictly inside disposable sandbox without modifying live OS.
    let authorized = CallerContext::authorized_human(
        "user:local-dev",
        &["normalize_invoice"],
        &[
            ("/home/user/invoice-studio", "read"),
            ("/home/user/invoice-studio", "write"),
        ],
    );
    let run = run_isolated_preview(project, &artifact, &sandbox, &authorized, &invocation)
        .expect("authorized caller should execute action inside disposable sandbox");
    assert!(!run.modifies_live_os);
    assert!(run.sandbox_destroyed_after_run);
    assert_eq!(run.live_os_sha256_before, run.live_os_sha256_after);
    assert_eq!(run.disposable_files_written.len(), 1);
    assert!(run.action_output.contains("INV-2026-042"));
    // Caller's input fixture map was never mutated either.
    assert_eq!(sandbox.files.len(), 1);

    // Unauthorized caller is strictly denied.
    let unauthorized = CallerContext::unauthorized("untrusted:peer");
    let denied = run_isolated_preview(project, &artifact, &sandbox, &unauthorized, &invocation);
    assert_eq!(
        denied,
        Err(StudioError::UnauthorizedCaller {
            caller_id: String::from("untrusted:peer"),
            action_id: String::from("normalize_invoice"),
        })
    );

    // Caller with action grant but missing concrete resource write grant is also denied.
    let partial = CallerContext::authorized_human(
        "user:read-only",
        &["normalize_invoice"],
        &[("/home/user/invoice-studio", "read")],
    );
    let denied_partial = run_isolated_preview(project, &artifact, &sandbox, &partial, &invocation);
    assert!(matches!(
        denied_partial,
        Err(StudioError::UnauthorizedCaller { .. })
    ));
}

#[test]
fn acceptance_2_exact_build_diagnostics_fix_rebuild_and_visual_layout_preserves_custom_logic() {
    let mut workspace = StudioWorkspace::new();
    workspace
        .create_project(ProjectTemplateConfig::accessible_sample(
            "ledger-app",
            "Ledger App",
        ))
        .unwrap();

    // Customize the hand-written logic block and deliberately introduce a missing semicolon on line 4
    // of the custom block so we can verify exact (file, line, column) navigation.
    let original_main = workspace
        .read_source("ledger-app", "src/main.rs")
        .unwrap()
        .to_string();
    let broken_main = original_main.replace(
        "let trimmed = normalize_record(input);",
        "let trimmed = normalize_record(input)",
    );
    let expected_error_line = broken_main
        .lines()
        .enumerate()
        .find_map(|(idx, line)| {
            if line.contains("let trimmed = normalize_record(input)") {
                Some((idx + 1, line.len() + 1))
            } else {
                None
            }
        })
        .expect("broken line must exist");

    workspace
        .write_source("ledger-app", "src/main.rs", broken_main)
        .unwrap();

    // Also introduce an undeclared action reference in src/actions.rs on line 4.
    let broken_actions = format!(
        "{}action ghost_action(x: str) -> read_only;\n",
        workspace
            .read_source("ledger-app", "src/actions.rs")
            .unwrap()
    );
    workspace
        .write_source("ledger-app", "src/actions.rs", broken_actions)
        .unwrap();

    let failed = compile_project(
        workspace.project("ledger-app").unwrap(),
        &workspace.toolchain,
        &BuildOptions::offline_no_ai(),
    );
    assert!(!failed.ok);
    assert!(failed.artifact.is_none());

    let semi_diag = failed
        .diagnostics
        .iter()
        .find(|d| d.file == "src/main.rs" && d.code == "E002_MISSING_SEMICOLON")
        .expect("missing semicolon diagnostic must be emitted");
    assert_eq!(semi_diag.line, expected_error_line.0);
    assert_eq!(semi_diag.column, expected_error_line.1);

    let action_diag = failed
        .diagnostics
        .iter()
        .find(|d| d.file == "src/actions.rs" && d.code == "E003_UNKNOWN_ACTION")
        .expect("unknown action diagnostic must be emitted");
    assert_eq!(action_diag.line, 4);
    assert_eq!(action_diag.column, 8);

    // Fix both errors and add rich hand-written custom logic inside the marker block.
    let custom_logic_body = "\n\
fn handle_process_record(input: &str) -> str {\n\
    // Hand-written domain rule: keep exact formatting & audit tag\n\
    let cleaned = trim_and_checksum(input);\n\
    emit status(\"custom-logic-intact\");\n\
    return cleaned;\n\
}\n";
    let fixed_main = replace_between_custom_markers(&original_main, custom_logic_body);
    workspace
        .write_source("ledger-app", "src/main.rs", fixed_main)
        .unwrap();
    workspace
        .write_source(
            "ledger-app",
            "src/actions.rs",
            String::from(
                "// Typed action bindings for RusticOS Studio\n\
                 action process_record(input: str, dry_preview: bool) -> local_write;\n\
                 action inspect_status() -> read_only;\n",
            ),
        )
        .unwrap();

    let clean_a = compile_project(
        workspace.project("ledger-app").unwrap(),
        &workspace.toolchain,
        &BuildOptions::offline_no_ai(),
    );
    let clean_b = compile_project(
        workspace.project("ledger-app").unwrap(),
        &workspace.toolchain,
        &BuildOptions::offline_no_ai(),
    );
    assert!(
        clean_a.ok,
        "rebuilt project must compile cleanly: {:?}",
        clean_a.diagnostics
    );
    assert_eq!(
        clean_a.artifact.as_ref().unwrap().artifact_sha256,
        clean_b.artifact.as_ref().unwrap().artifact_sha256,
        "build digest must be deterministic across repeated builds"
    );

    // Capture exact custom logic block before visual edits.
    let before_custom = workspace
        .project("ledger-app")
        .unwrap()
        .custom_logic_block()
        .unwrap()
        .to_string();
    assert_eq!(before_custom, custom_logic_body);

    // Perform visual layout edits: resize window, move/resize widget, update accessible label & add widget.
    let project_mut = workspace.project_mut("ledger-app").unwrap();
    let r1 = VisualLayoutEditor::resize_window(project_mut, 800, 520).unwrap();
    assert!(r1.hand_written_logic_preserved);
    assert_eq!(r1.custom_logic_sha256_before, r1.custom_logic_sha256_after);

    let r2 = VisualLayoutEditor::move_and_resize_widget(
        project_mut,
        "btn_run_action",
        Rect {
            x: 520,
            y: 40,
            width: 240,
            height: 44,
        },
    )
    .unwrap();
    assert!(r2.hand_written_logic_preserved);
    assert_eq!(r2.custom_logic_sha256_before, r2.custom_logic_sha256_after);

    let r3 = VisualLayoutEditor::update_widget_labels(
        project_mut,
        "btn_run_action",
        Some("Process Ledger Entry"),
        "Process current ledger entry and announce result",
        Some("Ctrl+Shift+Enter"),
    )
    .unwrap();
    assert!(r3.hand_written_logic_preserved);
    assert!(r3.accessible_metadata_valid);
    assert_eq!(r3.custom_logic_sha256_before, r3.custom_logic_sha256_after);

    let r4 = VisualLayoutEditor::add_widget(
        project_mut,
        LayoutWidget {
            id: String::from("btn_export_csv"),
            role: String::from("button"),
            label: String::from("Export CSV"),
            a11y_label: String::from("Export ledger records to open CSV file"),
            shortcut: Some(String::from("Ctrl+E")),
            bounds: Rect {
                x: 24,
                y: 440,
                width: 180,
                height: 40,
            },
        },
    )
    .unwrap();
    assert!(r4.hand_written_logic_preserved);
    assert_eq!(r4.custom_logic_sha256_before, r4.custom_logic_sha256_after);

    // Reject blank accessibility label and out-of-bounds geometry fail-closed.
    assert!(matches!(
        VisualLayoutEditor::update_widget_labels(project_mut, "btn_run_action", None, "   ", None),
        Err(StudioError::BlankAccessibilityLabel(_))
    ));
    assert!(matches!(
        VisualLayoutEditor::move_and_resize_widget(
            project_mut,
            "btn_run_action",
            Rect {
                x: 700,
                y: 40,
                width: 200,
                height: 40,
            },
        ),
        Err(StudioError::InvalidGeometry(_))
    ));

    // Verify byte-exact hand-written custom logic preservation and DNA UI accessibility sync.
    let project = workspace.project("ledger-app").unwrap();
    let after_custom = project.custom_logic_block().unwrap();
    assert_eq!(after_custom, before_custom);
    let dna_btn = project
        .dna
        .ui_controls
        .iter()
        .find(|c| c.id == "btn_run_action")
        .unwrap();
    assert_eq!(
        dna_btn.a11y_label,
        "Process current ledger entry and announce result"
    );
    assert_eq!(dna_btn.shortcut.as_deref(), Some("Ctrl+Shift+Enter"));
    assert!(
        project
            .dna
            .ui_controls
            .iter()
            .any(|c| c.id == "btn_export_csv")
    );
    validate_dna(&project.dna).expect("updated ApplicationDna must remain strictly valid");

    // Recompile after visual edits must succeed cleanly.
    let rebuilt = compile_project(
        project,
        &workspace.toolchain,
        &BuildOptions::offline_no_ai(),
    );
    assert!(
        rebuilt.ok,
        "post-layout build failed: {:?}",
        rebuilt.diagnostics
    );
}

#[test]
fn acceptance_3_offline_no_ai_signed_rpkg_v2_reproducibility_and_honest_self_hosting_matrix() {
    let mut workspace = StudioWorkspace::new();
    let mut cfg = ProjectTemplateConfig::accessible_sample("notes-mini", "Notes Mini");
    cfg.channel = DistributionChannel::OfflineArchive;
    workspace.create_project(cfg).unwrap();

    // Clean Edition host context (blocks AI packages when allow_ai == false).
    let clean_host = HostActivationContext {
        host_arch: String::from("x86_64"),
        host_abi_version: 1,
        clean_edition_block_ai: true,
        allow_ai: false,
        allow_source_migration: false,
    };

    let project = workspace.project("notes-mini").unwrap();

    // Build + export with AI disabled and network disabled.
    let offline_build = compile_project(
        project,
        &workspace.toolchain,
        &BuildOptions::offline_no_ai(),
    );
    assert!(offline_build.ok);
    let offline_artifact = offline_build.artifact.unwrap();
    assert!(!offline_artifact.ai_enabled);
    assert!(!offline_artifact.network_enabled);
    assert_eq!(offline_artifact.external_requests, 0);

    let offline_export = export_signed_rpkg_v2(
        project,
        &offline_artifact,
        &STUDIO_SIGNING_SEED,
        "studio.local/notes-mini",
        &clean_host,
    )
    .expect("offline signed RUSTPKG2 export must succeed and pass shared validator");
    assert!(offline_export.verified_by_shared_validator);
    assert_eq!(offline_export.external_requests, 0);
    assert!(!offline_export.host_assisted_proves_self_hosting);
    assert!(!offline_export.remaining_external_tools.is_empty());

    // Verify directly through rustic-pkg's real PackageV2 decoder and activation validator.
    let trusted_pk = ed25519_public_from_seed(&STUDIO_SIGNING_SEED);
    let untrusted_pk = ed25519_public_from_seed(&UNTRUSTED_SEED);
    let decoded = PackageV2::decode_and_verify(&offline_export.rpkg_bytes, &[trusted_pk])
        .expect("real shared PackageV2 validator must accept exported archive");
    assert_eq!(decoded.name, "notes-mini");
    validate_dna(&decoded.dna).expect("embedded DNA must pass shared validate_dna");
    let plan = validate_activation(&decoded, &clean_host, &[], None)
        .expect("0% AI Clean Edition host must accept exported Studio app");
    assert_eq!(plan.name, "notes-mini");
    assert_eq!(
        PackageV2::decode_and_verify(&offline_export.rpkg_bytes, &[untrusted_pk]),
        Err(PkgError::UntrustedSigner)
    );

    // Repeat build + export with AI flag enabled and compare artifacts byte-for-byte.
    let ai_build = compile_project(
        project,
        &workspace.toolchain,
        &BuildOptions::with_ai_enabled(false),
    );
    assert!(ai_build.ok);
    let ai_export = export_signed_rpkg_v2(
        project,
        &ai_build.artifact.unwrap(),
        &STUDIO_SIGNING_SEED,
        "studio.local/notes-mini",
        &clean_host,
    )
    .unwrap();

    let cmp = compare_offline_vs_ai_exports(&offline_export, &ai_export);
    assert!(cmp.artifacts_byte_identical);
    assert_eq!(cmp.offline_no_ai_sha256, cmp.ai_enabled_sha256);
    assert_eq!(cmp.offline_external_requests, 0);
    assert!(!cmp.host_assisted_proves_self_hosting);

    // Verify honest ToolchainMatrix inventory & 4 self-hosting progression milestones.
    let matrix = ToolchainMatrix::rustic_os_current();
    matrix
        .validate()
        .expect("default toolchain matrix must be structurally valid");
    const {
        assert!(!HOST_ASSISTED_PROVES_SELF_HOSTING);
    }
    assert!(!matrix.host_assisted_proves_self_hosting);
    assert!(!matrix.is_fully_self_hosting());

    assert!(
        !matrix
            .components_with_status(ToolchainAvailability::NativeOnGuest)
            .is_empty()
    );
    assert!(
        !matrix
            .components_with_status(ToolchainAvailability::CrossCompiled)
            .is_empty()
    );
    assert!(
        !matrix
            .components_with_status(ToolchainAvailability::HostedBuild)
            .is_empty()
    );
    assert!(
        !matrix
            .components_with_status(ToolchainAvailability::MissingDependency)
            .is_empty()
    );

    for stage in SelfHostingStage::ALL {
        let ms = matrix
            .milestone(stage)
            .expect("every self-hosting stage must be tracked separately");
        assert!(!ms.bootstrap_inputs.is_empty());
        assert!(!ms.verification_summary.is_empty());
    }
    let boot_stage = matrix
        .milestone(SelfHostingStage::RebuildBootableOsImage)
        .unwrap();
    assert!(!boot_stage.achievable_on_guest_today);
    assert_eq!(
        boot_stage.current_status,
        ToolchainAvailability::HostedBuild
    );
    assert!(
        boot_stage
            .external_tools_required
            .iter()
            .any(|t| t == "host:rustc")
    );
}

#[test]
fn ai_assist_scope_is_disabled_by_default_and_strictly_bounded_to_selected_ranges() {
    let mut workspace = StudioWorkspace::new();
    workspace
        .create_project(ProjectTemplateConfig::accessible_sample(
            "scoped-app",
            "Scoped App",
        ))
        .unwrap();

    // Default AI scope is OFF and denies all AI context reads.
    assert_eq!(
        workspace.request_ai_context_slice("scoped-app", "src/main.rs", 1, 3),
        Err(StudioError::AiDisabled)
    );

    // Reject /vault or traversal paths when configuring AI scope.
    assert!(matches!(
        AiAssistScope::scoped(vec![SelectedFileRange {
            file_path: String::from("/vault/secrets.txt"),
            start_line: 1,
            end_line: 5,
        }]),
        Err(StudioError::AiScopeViolation { .. })
    ));
    assert!(matches!(
        AiAssistScope::scoped(vec![SelectedFileRange {
            file_path: String::from("../outside.rs"),
            start_line: 1,
            end_line: 2,
        }]),
        Err(StudioError::AiScopeViolation { .. })
    ));

    // Allow strictly lines 1..=4 of src/actions.rs.
    let scope = AiAssistScope::scoped(vec![SelectedFileRange {
        file_path: String::from("src/actions.rs"),
        start_line: 1,
        end_line: 4,
    }])
    .unwrap();
    workspace.set_ai_scope("scoped-app", scope).unwrap();

    let allowed = workspace
        .request_ai_context_slice("scoped-app", "src/actions.rs", 1, 3)
        .expect("explicitly selected range must succeed");
    assert!(allowed.contains("action process_record"));

    // Unselected line or unselected file or /vault path is strictly blocked.
    assert!(matches!(
        workspace.request_ai_context_slice("scoped-app", "src/actions.rs", 1, 5),
        Err(StudioError::AiScopeViolation { .. })
    ));
    assert!(matches!(
        workspace.request_ai_context_slice("scoped-app", "src/main.rs", 1, 3),
        Err(StudioError::AiScopeViolation { .. })
    ));
    assert!(matches!(
        workspace.request_ai_context_slice("scoped-app", "/vault/keys.pem", 1, 1),
        Err(StudioError::AiScopeViolation { .. })
    ));
}

fn replace_between_custom_markers(source: &str, new_body: &str) -> String {
    let start = source.find(CUSTOM_LOGIC_START_MARKER).unwrap() + CUSTOM_LOGIC_START_MARKER.len();
    let end = source.find(CUSTOM_LOGIC_END_MARKER).unwrap();
    let mut out = String::new();
    out.push_str(&source[..start]);
    out.push_str(new_body);
    out.push_str(&source[end..]);
    assert_eq!(extract_custom_logic_block(&out).unwrap(), new_body);
    out
}
