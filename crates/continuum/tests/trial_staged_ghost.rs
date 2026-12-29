// SPDX-License-Identifier: Apache-2.0
//! Real `RusticFs<MemoryBlockDevice>` integration tests for Wave 3 / M126 Part 1:
//! `#257` CoW Change Preview, `#261` Focus/Battery-Aware Staged Updates & Clean Uninstall,
//! and `#270` Disposable Ghost Apps.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rustic_continuum::ghost_apps::{
    BackendAvailability, BackendClassifier, BackendMaturity, ExecutionBackend, ExportApproval,
    FreshInstallGrant, GHOST_APPS_SCHEMA_VERSION, GhostDocumentGrant, GhostError,
    GhostIsolationRuntime, GhostPromotionResult, GhostQuotas, GhostSession,
    PackageClassificationInput, PackageFormat, TerminationReason, capture_live_baseline,
    reconcile_ghost_after_reboot,
};
use rustic_continuum::staged_updates::{
    BackgroundJobRecord, BootReconcileOutcome, FocusState, GatingDecision,
    MAX_CONSECUTIVE_BOOT_FAILURES, PackagePermissionRecord, PowerState, RusticFsPkgFs,
    STAGED_UPDATES_SCHEMA_VERSION, StagedUpdateError, StagedUpdateManager, StagedUpdatePhase,
    StagingOutcome, StartupFailureOutcome, UpdateFaultPoint, UpdatePreferences, UpdateTimingWindow,
    uninstall_with_accounting, verify_installed_app_starts,
};
use rustic_continuum::trial::{
    AffectedService, ChangeKind, ChangePlanBuilder, DependencyConstraint, DependencyNode,
    EvidenceDomain, InventoryDiffKind, PackageProvenance, PlannedAction, PredictedMetric,
    PredictionBasis, RestartRequirement, RestartScope, RollbackCoverage, ServiceImpactKind,
    TRIAL_SCHEMA_VERSION, TrialError, TrialPromotionApproval, TrialSession, ValidatedVmEscalation,
    solve_dependency_graph,
};
use rustic_crypto::curve25519::ed25519_public_from_seed;
use rustic_crypto::sha256;
use rustic_pkg::{
    APP_DNA_SCHEMA_VERSION, ApplicationDna, DataClass, DataPathDecl, DependencySpec,
    DistributionChannel, FileClass, HostActivationContext, PackageV2, PkgFileV2, PkgManager,
    QuotaDecl, RequestedPermission, UpdatePolicy,
};
use rustic_rusticfs::{FileKind, MemoryBlockDevice, RusticFs, TreePath, TreeRef};

type MemFs = RusticFs<MemoryBlockDevice>;

const TEST_SEED: [u8; 32] = [0x42; 32];
const AC_POWER: PowerState = PowerState {
    on_ac_power: true,
    battery_pct: 100,
    power_saver_active: false,
    metered_network: false,
};

fn format_fs(blocks: usize) -> MemFs {
    RusticFs::format(MemoryBlockDevice::new(blocks), blocks as u64).expect("format")
}

fn ensure_dir(fs: &mut MemFs, path: &str, tick: u64) {
    let mut cur = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        if fs.stat(TreePath::new(TreeRef::Live, &cur)).is_err() {
            fs.mkdir(TreePath::new(TreeRef::Live, &cur), tick)
                .expect("mkdir");
        }
    }
}

fn write_live(fs: &mut MemFs, path: &str, data: &[u8], tick: u64) {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        ensure_dir(fs, parent, tick);
    }
    match fs.stat(TreePath::new(TreeRef::Live, path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(TreeRef::Live, path), 0, tick)
                .expect("truncate");
        }
        _ => {
            fs.create_file(TreePath::new(TreeRef::Live, path), tick)
                .expect("create");
        }
    }
    if !data.is_empty() {
        fs.write_at(TreePath::new(TreeRef::Live, path), 0, data, tick)
            .expect("write");
    }
}

fn read_live_opt(fs: &MemFs, path: &str) -> Option<Vec<u8>> {
    let st = fs.stat(TreePath::new(TreeRef::Live, path)).ok()?;
    let mut buf = vec![0u8; st.size as usize];
    if !buf.is_empty() {
        let n = fs
            .read_at(TreePath::new(TreeRef::Live, path), 0, &mut buf)
            .expect("read");
        buf.truncate(n);
    }
    Some(buf)
}

fn assert_live(fs: &MemFs, path: &str, expected: &[u8]) {
    assert_eq!(read_live_opt(fs, path).as_deref(), Some(expected));
}

fn dep_node(name: &str, ver: &str, reqs: &[(&str, &str, Option<&str>)]) -> DependencyNode {
    DependencyNode {
        name: name.into(),
        version: ver.into(),
        requires: reqs
            .iter()
            .map(|(n, min, max)| DependencyConstraint {
                name: (*n).into(),
                min_version: (*min).into(),
                max_version: max.map(Into::into),
            })
            .collect(),
    }
}

fn build_pkg(
    name: &str,
    ver: &str,
    deps: Vec<DependencySpec>,
    bin: &str,
    bytes: &[u8],
    cache: Option<&str>,
    user_dir: Option<&str>,
) -> (PackageV2, Vec<u8>) {
    let mut data_paths = vec![DataPathDecl {
        path: bin.into(),
        class: DataClass::PackageOwned,
        description: "bin".into(),
    }];
    let mut files = vec![PkgFileV2 {
        path: bin.into(),
        executable: true,
        file_class: FileClass::PackageOwned,
        bytes: bytes.to_vec(),
    }];
    if let Some(cp) = cache {
        data_paths.push(DataPathDecl {
            path: cp.into(),
            class: DataClass::Cache,
            description: "cache".into(),
        });
        files.push(PkgFileV2 {
            path: cp.into(),
            executable: false,
            file_class: FileClass::Cache,
            bytes: b"cache".to_vec(),
        });
    }
    if let Some(ud) = user_dir {
        data_paths.push(DataPathDecl {
            path: ud.into(),
            class: DataClass::UserData,
            description: "user".into(),
        });
    }
    let dna = ApplicationDna {
        schema_version: APP_DNA_SCHEMA_VERSION.into(),
        id: name.into(),
        version: ver.into(),
        arch: "x86_64".into(),
        abi_min: 1,
        abi_max: 2,
        publisher_id: "rusticos.firstparty".into(),
        channel: DistributionChannel::Store,
        provenance: format!("git:rustic-os/apps/{name}@v{ver}"),
        update_policy: UpdatePolicy::StagedAuto,
        ui_controls: Vec::new(),
        actions: Vec::new(),
        data_schemas: Vec::new(),
        formats: Vec::new(),
        dependencies: deps,
        requested_permissions: vec![RequestedPermission {
            resource: format!("/home/user/{name}"),
            action_mask: "read|write".into(),
            reason: "User docs".into(),
        }],
        quotas: QuotaDecl {
            max_memory_kib: 8_192,
            max_disk_kib: 16_384,
            max_open_files: 32,
            max_cpu_pct: 50,
        },
        data_paths,
        components: Vec::new(),
        conformance_fixtures: Vec::new(),
    };
    let pkg = PackageV2::create_signed(&TEST_SEED, "store.rusticos.local/official", dna, files)
        .expect("sign");
    let raw = pkg.encode();
    (pkg, raw)
}

fn simple_pkg(name: &str, ver: &str, bin: &str, bytes: &[u8]) -> (PackageV2, Vec<u8>) {
    let ud = format!("/home/user/{name}");
    build_pkg(name, ver, Vec::new(), bin, bytes, None, Some(&ud))
}

fn plan_b(id: u64, kind: ChangeKind, target: &str, scope: &str) -> ChangePlanBuilder {
    ChangePlanBuilder::new(id, kind, target, scope, EvidenceDomain::HostFixture)
}

fn trial_ok(id: u64, plan: [u8; 32], preview: [u8; 32]) -> TrialPromotionApproval {
    TrialPromotionApproval {
        approval_id: id,
        plan_digest: plan,
        preview_digest: preview,
        hardware_confirmed: true,
        expires_tick: 200,
    }
}

fn install_live(fs: &mut MemFs, pm: &mut PkgManager, raw: &[u8], auto: bool, tick: u64) {
    let pk = ed25519_public_from_seed(&TEST_SEED);
    let host = HostActivationContext::default_x86_64();
    let mut a = RusticFsPkgFs::live(fs, tick);
    pm.install_v2_and_activate(&mut a, raw, &[pk], &host, auto, tick)
        .expect("install");
}

fn stage_m(
    mgr: &mut StagedUpdateManager,
    fs: &mut MemFs,
    raw: &[u8],
    fault: UpdateFaultPoint,
    tick: u64,
) -> Result<StagingOutcome, StagedUpdateError> {
    let pk = ed25519_public_from_seed(&TEST_SEED);
    mgr.stage_update(
        fs,
        raw,
        &[pk],
        FocusState::Idle,
        AC_POWER,
        3,
        true,
        fault,
        tick,
    )
}

fn cls(name: &str, format: PackageFormat, arch: &str) -> PackageClassificationInput {
    PackageClassificationInput {
        package_name: name.into(),
        format,
        arch: arch.into(),
        provenance_label: "fixture".into(),
        signed_and_trusted: true,
        fairplay_drm_encrypted: false,
        requires_arm64_uikit: false,
    }
}

fn doc_grant(id: u64, path: &str) -> GhostDocumentGrant {
    GhostDocumentGrant {
        grant_id: id,
        document_path: path.into(),
        read_only_input: true,
        issued_tick: 10,
        expires_tick: 500,
        temporary_trial_grant: true,
    }
}

fn install_grant(id: u64, raw: &[u8], reuses: bool, hw: bool, issued: u64) -> FreshInstallGrant {
    FreshInstallGrant {
        grant_id: id,
        expected_package_sha256: sha256(raw),
        freshly_issued_for_install: true,
        reuses_temporary_trial_grant: reuses,
        hardware_confirmed: hw,
        issued_tick: issued,
        expires_tick: 500,
        approved_permissions: vec!["/home/user/viewer:read|write".into()],
    }
}

fn launch_g(
    fs: &mut MemFs,
    id: u64,
    c: &PackageClassificationInput,
    g: GhostDocumentGrant,
    t: u64,
) -> Result<GhostSession, GhostError> {
    let rt = GhostIsolationRuntime::default();
    GhostSession::launch(
        fs,
        id,
        c,
        &rt,
        g,
        GhostQuotas::default(),
        b"\x7fELF-ghost",
        t,
    )
}

fn promote_g(
    s: GhostSession,
    fs: &mut MemFs,
    pm: &mut PkgManager,
    raw: &[u8],
    g: &FreshInstallGrant,
) -> Result<GhostPromotionResult, GhostError> {
    let pk = ed25519_public_from_seed(&TEST_SEED);
    let host = HostActivationContext::default_x86_64();
    s.promote_to_installed(fs, pm, raw, &[pk], &host, g, 36)
}

#[test]
fn trial_cow_preview_all_five_change_kinds_epistemic_tags_and_promote_or_reclaim() {
    let mut fs = format_fs(2048);
    let pk = ed25519_public_from_seed(&TEST_SEED);
    for dir in ["/opt", "/var/pkg", "/etc/app", "/models"] {
        ensure_dir(&mut fs, dir, 1);
    }
    write_live(&mut fs, "/etc/app/editor.conf", b"theme=light\ntabs=4\n", 2);
    write_live(&mut fs, "/opt/old-tool.elf", b"\x7fELF-old-tool-v1", 2);

    // 1. Deterministic dependency solver: topological order + cycle refusal.
    let nodes = vec![
        dep_node(
            "app-notes",
            "1.0.0",
            &[("lib-core", "1.0.0", Some("2.0.0"))],
        ),
        dep_node("lib-core", "1.2.0", &[]),
    ];
    let solved = solve_dependency_graph(&nodes, &BTreeMap::new()).expect("solve");
    assert_eq!(solved.ordered_packages, vec!["lib-core", "app-notes"]);
    let cyclic = vec![
        dep_node("a", "1.0.0", &[("b", "1.0.0", None)]),
        dep_node("b", "1.0.0", &[("a", "1.0.0", None)]),
    ];
    let cyc = solve_dependency_graph(&cyclic, &BTreeMap::new());
    assert!(matches!(cyc, Err(TrialError::DependencyCycle(_))));

    // 2. ChangeKind::Install (PackageV2), epistemic tags, live untouched, reclaim & exact promote.
    let (p1, raw1) = simple_pkg("app-notes", "1.0.0", "/opt/app-notes/bin", b"\x7fELF-n1");
    let plan = plan_b(1, ChangeKind::Install, "app-notes", "/")
        .with_provenance(PackageProvenance {
            signer_pubkey: pk,
            channel: DistributionChannel::Store,
            source_identity: p1.source_identity.clone(),
            publisher_id: Some(p1.dna.publisher_id.clone()),
            dna_sha256: Some(p1.dna_sha256),
        })
        .with_dependencies(nodes)
        .with_affected_services(vec![AffectedService {
            name: "service:notes".into(),
            impact: ServiceImpactKind::ReloadConfig,
            basis: PredictionBasis::Estimated,
            domain: EvidenceDomain::HostFixture,
            reason: "DNA".into(),
        }])
        .with_disk_estimate(PredictedMetric::estimated(
            4096,
            EvidenceDomain::HostFixture,
            "arc",
        ))
        .with_memory_estimate(PredictedMetric::unknown(
            EvidenceDomain::UntestedPhysicalHardware,
            "unmeasured",
        ))
        .with_restart(RestartRequirement {
            required: false,
            scope: RestartScope::AppOnly,
            basis: PredictionBasis::Estimated,
            domain: EvidenceDomain::HostFixture,
            reason: "User app".into(),
        })
        .with_rollback(RollbackCoverage::FullCow, PredictionBasis::Measured)
        .add_action(PlannedAction::InstallPackageV2 {
            pkg_bytes: raw1,
            trusted_pubkeys: vec![pk],
        })
        .build(&BTreeMap::new())
        .expect("plan");

    assert_eq!(plan.schema_version, TRIAL_SCHEMA_VERSION);
    assert_eq!(plan.disk_estimate_bytes.basis, PredictionBasis::Estimated);
    assert_eq!(plan.memory_estimate_kib.basis, PredictionBasis::Unknown);
    assert_eq!(
        plan.memory_estimate_kib.domain,
        EvidenceDomain::UntestedPhysicalHardware
    );

    let probe = vec!["/opt/app-notes/bin".to_string()];
    let mut s = TrialSession::begin(&mut fs, plan.clone(), None, &probe, 10).expect("trial 1");
    assert!(s.report().live_unchanged && s.external_dispatches() == 0);
    assert_eq!(
        s.attempt_external_dispatch("https://telemetry.invalid"),
        Err(TrialError::ExternalSideEffectForbidden)
    );
    assert_eq!(
        (
            s.external_dispatches(),
            s.report().blocked_external_attempts
        ),
        (0, 1)
    );
    assert_eq!(
        s.report().measured_disk_delta_bytes.basis,
        PredictionBasis::Measured
    );
    assert_eq!(s.report().startup_probe_diff.newly_passing, probe);
    assert!(read_live_opt(&fs, "/opt/app-notes/bin").is_none());
    let rec = s.reclaim(&mut fs).expect("reclaim");
    assert!(
        rec.live_unchanged && rec.fsck_clean && read_live_opt(&fs, "/opt/app-notes/bin").is_none()
    );

    let s2 = TrialSession::begin(&mut fs, plan.clone(), None, &probe, 20).expect("trial 2");
    let bad = trial_ok(1, plan.plan_digest, [0xEE; 32]);
    assert_eq!(
        s2.clone().promote(&mut fs, &bad, 25),
        Err(TrialError::PreviewDigestMismatch)
    );
    let ok = trial_ok(2, plan.plan_digest, s2.report().preview_digest);
    assert!(s2.promote(&mut fs, &ok, 25).expect("promote").fsck_clean);
    assert_live(&fs, "/opt/app-notes/bin", b"\x7fELF-n1");

    // 3. Upgrade, Remove, ConfigEdit, ModelLoad.
    let (_, raw2) = simple_pkg(
        "app-notes",
        "2.0.0",
        "/opt/app-notes/bin",
        b"\x7fELF-notes-v2",
    );
    let upg_plan = plan_b(2, ChangeKind::Upgrade, "app-notes", "/")
        .add_action(PlannedAction::InstallPackageV2 {
            pkg_bytes: raw2,
            trusted_pubkeys: vec![pk],
        })
        .build(&BTreeMap::new())
        .expect("upg");
    let upg = TrialSession::begin(&mut fs, upg_plan, None, &probe, 30).expect("upg trial");
    assert!(
        upg.report()
            .inventory_diff
            .entries
            .iter()
            .any(|e| e.path == "/opt/app-notes/bin" && e.kind == InventoryDiffKind::Modified)
    );
    assert!(upg.reclaim(&mut fs).expect("reclaim upg").live_unchanged);

    let rm_plan = plan_b(3, ChangeKind::Remove, "old-tool", "/opt")
        .with_rollback(
            RollbackCoverage::PartialUserDataOnly,
            PredictionBasis::Estimated,
        )
        .add_action(PlannedAction::RemovePackageFiles {
            package_name: "old-tool".into(),
            paths: vec!["/opt/old-tool.elf".into()],
        })
        .build(&BTreeMap::new())
        .expect("rm");
    let rm = TrialSession::begin(&mut fs, rm_plan, None, &["/opt/old-tool.elf".into()], 40)
        .expect("rm trial");
    assert_eq!(rm.report().inventory_diff.removed_count, 1);
    assert_eq!(
        rm.report().startup_probe_diff.regressions,
        vec!["/opt/old-tool.elf"]
    );
    assert!(rm.reclaim(&mut fs).expect("reclaim rm").live_unchanged);

    let cfg_plan = plan_b(4, ChangeKind::ConfigEdit, "editor.conf", "/etc/app")
        .add_action(PlannedAction::ConfigEdit {
            path: "/etc/app/editor.conf".into(),
            key: "theme".into(),
            value: "aurora-dark".into(),
        })
        .build(&BTreeMap::new())
        .expect("cfg");
    let cfg = TrialSession::begin(
        &mut fs,
        cfg_plan.clone(),
        None,
        &["/etc/app/editor.conf".into()],
        50,
    )
    .expect("cfg trial");
    assert_eq!(cfg.report().inventory_diff.modified_count, 1);
    assert_live(&fs, "/etc/app/editor.conf", b"theme=light\ntabs=4\n");
    let cfg_ok = trial_ok(3, cfg_plan.plan_digest, cfg.report().preview_digest);
    cfg.promote(&mut fs, &cfg_ok, 55).expect("promote cfg");
    assert_live(&fs, "/etc/app/editor.conf", b"theme=aurora-dark\ntabs=4\n");

    let mdl_plan = ChangePlanBuilder::new(
        5,
        ChangeKind::ModelLoad,
        "tiny-embed",
        "/models",
        EvidenceDomain::BootedQemuGuest,
    )
    .with_memory_estimate(PredictedMetric::estimated(
        131_072,
        EvidenceDomain::BootedQemuGuest,
        "quant",
    ))
    .add_action(PlannedAction::LoadModelArtifact {
        manifest_path: "/models/tiny-embed.toml".into(),
        manifest_bytes: b"model = \"tiny-embed\"\n".to_vec(),
        weights_path: "/models/tiny-embed.weights".into(),
        weights_bytes: vec![0xAB; 512],
        estimated_ram_kib: 131_072,
    })
    .build(&BTreeMap::new())
    .expect("mdl");
    let mdl = TrialSession::begin(
        &mut fs,
        mdl_plan,
        None,
        &["/models/tiny-embed.toml".into()],
        60,
    )
    .expect("mdl trial");
    assert_eq!(mdl.report().inventory_diff.added_count, 2);
    assert!(mdl.report().live_unchanged && read_live_opt(&fs, "/models/tiny-embed.toml").is_none());
    assert!(mdl.reclaim(&mut fs).expect("reclaim mdl").fsck_clean);
}

#[test]
fn trial_system_level_changes_require_validated_disposable_vm_escalation() {
    let mut fs = format_fs(1024);
    write_live(&mut fs, "/boot/kernel.elf", b"\x7fELF-kernel-v1", 2);

    let plan = ChangePlanBuilder::new(
        99,
        ChangeKind::Upgrade,
        "kernel-slot-b",
        "/boot",
        EvidenceDomain::DisposableVm,
    )
    .with_restart(RestartRequirement {
        required: true,
        scope: RestartScope::SystemReboot,
        basis: PredictionBasis::Measured,
        domain: EvidenceDomain::DisposableVm,
        reason: "Kernel update".into(),
    })
    .with_rollback(RollbackCoverage::ManualRequired, PredictionBasis::Estimated)
    .add_action(PlannedAction::WriteFile {
        path: "/boot/kernel.elf".into(),
        bytes: b"\x7fELF-kernel-v2".to_vec(),
        executable: true,
    })
    .build(&BTreeMap::new())
    .expect("sys plan");

    assert_eq!(
        TrialSession::begin(&mut fs, plan.clone(), None, &[], 10).unwrap_err(),
        TrialError::SystemEscalationRequiresValidatedVm
    );
    let wrong_vm = ValidatedVmEscalation {
        vm_receipt_id: 7,
        plan_digest: plan.plan_digest,
        evidence_domain: EvidenceDomain::HostFixture,
        validated: true,
        summary: "host fixture insufficient".into(),
    };
    assert_eq!(
        TrialSession::begin(&mut fs, plan.clone(), Some(&wrong_vm), &[], 11).unwrap_err(),
        TrialError::SystemEscalationRequiresValidatedVm
    );
    assert!(fs.branch_ids().is_empty());

    let valid_vm = ValidatedVmEscalation {
        evidence_domain: EvidenceDomain::DisposableVm,
        vm_receipt_id: 8,
        ..wrong_vm
    };
    let s = TrialSession::begin(
        &mut fs,
        plan,
        Some(&valid_vm),
        &["/boot/kernel.elf".into()],
        12,
    )
    .expect("vm trial");
    assert!(s.report().vm_escalation_verified && s.report().live_unchanged);
    assert_live(&fs, "/boot/kernel.elf", b"\x7fELF-kernel-v1");
    assert!(s.reclaim(&mut fs).expect("reclaim").fsck_clean);
}

#[test]
fn staged_updates_focus_battery_gating_ad_free_and_clean_uninstall_shared_dep() {
    let mut fs = format_fs(2048);
    let pk = ed25519_public_from_seed(&TEST_SEED);

    let bad = UpdatePreferences {
        sponsored_placements_allowed: true,
        ..UpdatePreferences::default()
    };
    assert_eq!(
        StagedUpdateManager::new(bad).unwrap_err(),
        StagedUpdateError::AdFreePolicyViolation
    );

    write_live(
        &mut fs,
        "/home/user/docs/report.md",
        b"Quarterly report\n",
        1,
    );
    write_live(&mut fs, "/var/data/notes/ledger.txt", b"ledger=100\n", 1);
    write_live(
        &mut fs,
        "/home/user/.config/theme.conf",
        b"theme=aurora-dark\n",
        1,
    );

    let prefs = UpdatePreferences {
        timing_window: UpdateTimingWindow {
            start_hour_utc: 2,
            end_hour_utc: 6,
            manual_only: false,
        },
        bandwidth_cap_kib_per_sec: 1024,
        min_battery_pct_on_dc: 40,
        user_customization_paths: vec!["/home/user/.config/theme.conf".into()],
        ai_enabled: false,
        ..UpdatePreferences::default()
    };
    let mut upd_mgr = StagedUpdateManager::new(prefs).expect("prefs");

    let low_dc = PowerState {
        on_ac_power: false,
        battery_pct: 20,
        power_saver_active: true,
        metered_network: true,
    };
    let def = upd_mgr.evaluate_gating(&fs, FocusState::DeepFocus, low_dc, 14, false, 4096);
    assert!(matches!(def, GatingDecision::Defer { ref reasons } if reasons.len() >= 4));

    let (_, raw_lib) = build_pkg(
        "lib-shared",
        "1.0.0",
        Vec::new(),
        "/usr/lib/lib-shared.so",
        b"\x7fELF-shared",
        None,
        None,
    );
    let st = upd_mgr
        .stage_update(
            &mut fs,
            &raw_lib,
            &[pk],
            FocusState::Idle,
            AC_POWER,
            3,
            false,
            UpdateFaultPoint::None,
            10,
        )
        .expect("stage lib");
    assert_eq!(st.record.schema_version, STAGED_UPDATES_SCHEMA_VERSION);
    assert!(st.resource_report.foreground_responsive && st.resource_report.ai_disabled_compatible);

    // Install auto-installed shared dep + 2 sibling apps depending on it.
    let mut pm = PkgManager::new();
    let dep = vec![DependencySpec {
        name: "lib-shared".into(),
        min_version: "1.0.0".into(),
        max_version: None,
    }];
    let (_, raw_a) = build_pkg(
        "app-alpha",
        "1.0.0",
        dep.clone(),
        "/opt/app-alpha/bin",
        b"\x7fELF-a",
        Some("/var/cache/app-alpha/idx.bin"),
        Some("/home/user/docs"),
    );
    let (_, raw_b) = build_pkg(
        "app-beta",
        "1.0.0",
        dep,
        "/opt/app-beta/bin",
        b"\x7fELF-b",
        Some("/var/cache/app-beta/idx.bin"),
        Some("/var/data/notes"),
    );
    install_live(&mut fs, &mut pm, &raw_lib, true, 20);
    install_live(&mut fs, &mut pm, &raw_a, false, 21);
    install_live(&mut fs, &mut pm, &raw_b, false, 22);

    let perms = vec![
        PackagePermissionRecord {
            grant_id: 1,
            package_name: "app-alpha".into(),
            resource: "/home/user/docs".into(),
            action_mask: "read|write".into(),
        },
        PackagePermissionRecord {
            grant_id: 2,
            package_name: "app-beta".into(),
            resource: "/var/data/notes".into(),
            action_mask: "read|write".into(),
        },
    ];
    let jobs = vec![
        BackgroundJobRecord {
            job_id: "j-a".into(),
            package_name: "app-alpha".into(),
            command: "/opt/app-alpha/bin".into(),
            active: true,
        },
        BackgroundJobRecord {
            job_id: "j-b".into(),
            package_name: "app-beta".into(),
            command: "/opt/app-beta/bin".into(),
            active: true,
        },
    ];

    let rep = uninstall_with_accounting(&mut fs, &mut pm, "app-alpha", false, &perms, &jobs, 30)
        .expect("rm alpha");
    assert!(rep.fsck_clean && rep.gc_removed_dependencies.is_empty());
    assert_eq!(
        rep.retained_shared_dependencies[0].dependency_name,
        "lib-shared"
    );
    assert_eq!(
        rep.retained_shared_dependencies[0].remaining_dependents,
        vec!["app-beta"]
    );
    assert_eq!(rep.remaining_files[0].path, "/var/cache/app-alpha/idx.bin");
    assert_eq!(
        (
            rep.revoked_permissions.len(),
            rep.remaining_permissions.len()
        ),
        (1, 1)
    );
    assert_eq!(
        (
            rep.stopped_background_jobs.len(),
            rep.remaining_background_jobs.len()
        ),
        (1, 1)
    );
    assert!(!rep.stopped_background_jobs[0].active);
    assert!(
        rep.preserved_user_documents.len() >= 2
            && rep
                .preserved_user_documents
                .iter()
                .all(|u| u.verified_unchanged)
    );

    // Sibling app-beta still starts cleanly; removing app-beta GCs orphan lib-shared while preserving user docs.
    let check_b = verify_installed_app_starts(&mut fs, &pm, "app-beta", 31).expect("check beta");
    assert!(check_b.installed && check_b.can_start_cleanly);
    let rep2 = uninstall_with_accounting(
        &mut fs,
        &mut pm,
        "app-beta",
        true,
        &rep.remaining_permissions,
        &rep.remaining_background_jobs,
        40,
    )
    .expect("rm beta");
    assert_eq!(rep2.gc_removed_dependencies, vec!["lib-shared"]);
    assert!(
        rep2.remaining_files.is_empty()
            && rep2.remaining_permissions.is_empty()
            && rep2.remaining_background_jobs.is_empty()
    );
    assert_live(&fs, "/home/user/docs/report.md", b"Quarterly report\n");
    assert_live(&fs, "/var/data/notes/ledger.txt", b"ledger=100\n");
}

#[test]
fn staged_updates_fault_injection_low_disk_interrupted_power_loss_and_loop_breaker() {
    use UpdateFaultPoint as F;
    let pk = ed25519_public_from_seed(&TEST_SEED);
    let host = HostActivationContext::default_x86_64();
    let (_, raw_v1) = simple_pkg("writer", "1.0.0", "/opt/writer/bin", b"\x7fELF-w1");
    let (_, raw_v2) = simple_pkg("writer", "2.0.0", "/opt/writer/bin", b"\x7fELF-w2-bad");

    // 1. Low-disk rejection leaves volume clean.
    let mut tiny_fs = format_fs(64);
    let mut low = StagedUpdateManager::new(UpdatePreferences {
        min_free_reserve_blocks: 60,
        ..UpdatePreferences::default()
    })
    .expect("low");
    let low_err = stage_m(&mut low, &mut tiny_fs, &raw_v2, F::None, 1);
    assert!(matches!(
        low_err,
        Err(StagedUpdateError::InsufficientDiskSpace { .. })
    ));
    tiny_fs.fsck().expect("tiny fsck");

    let mut fs = format_fs(2048);
    let draft1 = "/home/user/drafts/proposal.draft";
    let draft2 = "/home/user/drafts/late-unsaved.md";
    write_live(&mut fs, "/home/user/.config/theme.conf", b"theme=dark\n", 1);
    write_live(&mut fs, draft1, b"Unsaved draft v1", 1);
    let mut pm = PkgManager::new();
    install_live(&mut fs, &mut pm, &raw_v1, false, 2);

    let mut mgr = StagedUpdateManager::new(UpdatePreferences {
        user_customization_paths: vec!["/home/user/.config/theme.conf".into()],
        ai_enabled: false,
        ..UpdatePreferences::default()
    })
    .expect("mgr");
    mgr.register_unsaved_draft(draft1);

    // 2. Interrupted staging -> clean recovery, v1 intact.
    let int_err = stage_m(&mut mgr, &mut fs, &raw_v2, F::InterruptDuringStaging, 10);
    assert_eq!(
        int_err,
        Err(StagedUpdateError::SimulatedFault(F::InterruptDuringStaging))
    );
    let rec = mgr
        .recover_after_interruption(&mut fs, 11)
        .expect("recover");
    assert!(rec.cleaned_staging_path.is_some() && rec.fsck_clean);
    assert_eq!(rec.phase, StagedUpdatePhase::Aborted);
    assert_live(&fs, "/opt/writer/bin", b"\x7fELF-w1");

    // 3. Power loss during activation + unmount/remount -> rollback to LKG preserving drafts.
    stage_m(&mut mgr, &mut fs, &raw_v2, F::None, 20).expect("stage");
    let pwr = mgr.activate_staged_update(&mut fs, &[pk], &host, F::PowerLossDuringActivation, 21);
    assert_eq!(
        pwr,
        Err(StagedUpdateError::SimulatedFault(
            F::PowerLossDuringActivation
        ))
    );
    let mut fs = RusticFs::mount(fs.into_device()).expect("remount");
    let boot = mgr.reconcile_after_boot(&mut fs, 30).expect("reconcile");
    assert!(matches!(
        boot,
        BootReconcileOutcome::RolledBackInterruptedActivation {
            fsck_clean: true,
            ..
        }
    ));
    assert_live(&fs, "/opt/writer/bin", b"\x7fELF-w1");
    assert_live(&fs, draft1, b"Unsaved draft v1");

    // 4. Failed startup & restart-loop breaker (2 failures) keeps brand-new unsaved draft!
    stage_m(&mut mgr, &mut fs, &raw_v2, F::None, 40).expect("stage 2");
    let act = mgr
        .activate_staged_update(&mut fs, &[pk], &host, F::None, 41)
        .expect("activate");
    assert!(act.customizations_preserved);
    write_live(&mut fs, draft2, b"Keep across rollback!", 42);
    mgr.register_unsaved_draft(draft2);

    assert_eq!(MAX_CONSECUTIVE_BOOT_FAILURES, 2);
    let f1 = mgr
        .report_startup_failure(&mut fs, "crash 1", 43)
        .expect("f1");
    assert_eq!(
        f1,
        StartupFailureOutcome::RetryAllowed {
            consecutive_failures: 1,
            remaining_before_rollback: 1
        }
    );
    let f2 = mgr
        .report_startup_failure(&mut fs, "crash 2", 44)
        .expect("f2");
    assert!(matches!(
        f2,
        StartupFailureOutcome::RolledBackByLoopBreaker {
            restart_loop_broken: true,
            fsck_clean: true,
            ..
        }
    ));
    assert_live(&fs, "/opt/writer/bin", b"\x7fELF-w1");
    assert_live(&fs, draft2, b"Keep across rollback!");
    assert_live(&fs, "/home/user/.config/theme.conf", b"theme=dark\n");
    let f3 = mgr
        .report_startup_failure(&mut fs, "crash 3", 45)
        .expect("f3");
    assert!(matches!(
        f3,
        StartupFailureOutcome::AlreadyRolledBackLoopStopped { .. }
    ));
    let restage = stage_m(&mut mgr, &mut fs, &raw_v2, F::None, 46);
    assert!(matches!(
        restage,
        Err(StagedUpdateError::RestartLoopBreakerTripped { .. })
    ));
}

#[test]
fn ghost_app_single_doc_viewer_export_and_discard_preserves_live_state() {
    use BackendMaturity as M;
    use ExecutionBackend as B;
    use PackageFormat as PF;

    let mut fs = format_fs(2048);
    write_live(&mut fs, "/etc/startup/desktop.conf", b"shell=aurora\n", 1);
    write_live(&mut fs, "/var/pkg/base.meta", b"name=base\n", 1);
    write_live(
        &mut fs,
        "/home/user/inbox/invoice.txt",
        b"Invoice #901=42\n",
        2,
    );
    write_live(
        &mut fs,
        "/home/user/private/secrets.txt",
        b"TOP SECRET\n",
        2,
    );

    // Verify all 7 execution backends carry honest maturity & CoW non-isolation flag.
    let avail = BackendAvailability {
        linux_app_domain_vm: true,
        windows_app_domain_vm: true,
        macos_app_domain_vm: true,
        android_app_domain_vm: true,
        ios_app_domain_vm: true,
        ..BackendAvailability::default_x86_64()
    };
    let matrix = [
        (PF::RusticPkgV2, "x86_64", B::NativeRustic, M::Verified),
        (PF::WasiComponent, "wasm32", B::WasiSandboxed, M::Verified),
        (PF::LinuxElf, "x86_64", B::LinuxAppDomain, M::Experimental),
        (
            PF::WindowsPe,
            "x86_64",
            B::WindowsAppDomain,
            M::Experimental,
        ),
        (
            PF::MacOsAppBundle,
            "x86_64",
            B::MacOsAppDomain,
            M::Experimental,
        ),
        (
            PF::AndroidApk,
            "x86_64",
            B::AndroidAppDomain,
            M::Experimental,
        ),
        (PF::IosIpa, "x86_64", B::IosAppDomain, M::Experimental),
    ];
    for (fmt, arch, be, mat) in matrix {
        let rep = BackendClassifier::classify(&cls("probe", fmt, arch), &avail);
        assert_eq!(rep.schema_version, GHOST_APPS_SCHEMA_VERSION);
        assert_eq!((rep.recommended_backend, rep.maturity), (Some(be), mat));
        assert!(rep.cow_alone_is_not_process_isolation && !rep.unconfined_native_fallback_allowed);
        assert!(rep.can_launch_ghost);
    }

    let c = cls("pdf-viewer", PF::RusticPkgV2, "x86_64");
    let g = doc_grant(700, "/home/user/inbox/invoice.txt");
    let mut s = launch_g(&mut fs, 1, &c, g, 15).expect("launch");
    assert_eq!(s.package_name(), "pdf-viewer");
    assert_eq!(
        s.read_granted_document(&fs, 16).expect("read"),
        b"Invoice #901=42\n"
    );
    let denied = s.read_in_session(&fs, "/home/user/private/secrets.txt", 16);
    assert!(matches!(
        denied,
        Err(GhostError::OutOfScopeReadDenied { .. })
    ));

    let out_file = format!("{}/invoice-summary.txt", s.output_dir());
    let summary = b"Summary: Invoice #901 -> 42\n";
    s.write_in_session(&mut fs, &out_file, summary, 17)
        .expect("write out");
    s.register_descendant(9902, 17).expect("child");
    s.register_handle(2, &out_file, true, 17).expect("handle");

    let approval = ExportApproval {
        approval_id: 701,
        source_in_session: out_file,
        destination_path: "/home/user/exports/invoice-summary.txt".into(),
        expected_sha256: sha256(summary),
        hardware_confirmed: true,
        expires_tick: 500,
    };
    assert!(
        !s.export_selected_output(&mut fs, &approval, 18)
            .expect("export")
            .app_installed
    );
    assert_live(&fs, "/home/user/exports/invoice-summary.txt", summary);

    let cl = s
        .cleanup_after_termination(&mut fs, TerminationReason::NormalClose, 20)
        .expect("cl");
    assert!(cl.live_inventory_identical && cl.startup_entries_identical && cl.fsck_clean);
    assert_eq!(
        (cl.terminated_descendants.len(), cl.closed_handles.len()),
        (2, 2)
    );
    assert!(fs.branch_ids().is_empty() && read_live_opt(&fs, "/var/pkg/pdf-viewer.meta").is_none());
}

#[test]
fn ghost_app_negative_cases_unsupported_denials_reboot_cleanup_and_fresh_install_grant() {
    let mut fs = format_fs(2048);
    write_live(&mut fs, "/etc/startup/desktop.conf", b"shell=aurora\n", 1);
    write_live(&mut fs, "/var/pkg/base.meta", b"name=base\n", 1);
    write_live(&mut fs, "/home/user/doc.txt", b"hello ghost\n", 2);
    let grant = doc_grant(800, "/home/user/doc.txt");

    // 1. Unsupported packages / missing isolation refuse launch with structured CompatibilityReport.
    let mut drm_ios = cls("drm-ios", PackageFormat::IosIpa, "armv7");
    drm_ios.fairplay_drm_encrypted = true;
    let mut arm_ios = cls("arm-ios", PackageFormat::IosIpa, "arm64");
    arm_ios.requires_arm64_uikit = true;
    let unsupported = [
        drm_ios,
        arm_ios,
        cls("foreign-linux", PackageFormat::LinuxElf, "x86_64"),
        cls("play-aab", PackageFormat::AndroidAab, "x86_64"),
        cls("mystery", PackageFormat::Unknown, "x86_64"),
    ];
    for case in &unsupported {
        match launch_g(&mut fs, 90, case, grant.clone(), 15).unwrap_err() {
            GhostError::IsolationUnavailable(r) => {
                assert!(
                    !r.can_launch_ghost
                        && r.cow_alone_is_not_process_isolation
                        && !r.unconfined_native_fallback_allowed
                        && !r.blockers.is_empty()
                );
            }
            other => panic!("expected IsolationUnavailable, got {other:?}"),
        }
    }
    assert!(fs.branch_ids().is_empty());

    // 2. Out-of-scope write & background persistence denied.
    let native = cls("quick-viewer", PackageFormat::RusticPkgV2, "x86_64");
    let mut s = launch_g(&mut fs, 2, &native, grant.clone(), 20).expect("launch 2");
    for bad_path in ["/home/user/doc.txt", "/etc/startup/evil.conf"] {
        let w = s.write_in_session(&mut fs, bad_path, b"bad", 21);
        assert!(matches!(w, Err(GhostError::OutOfScopeWriteDenied { .. })));
    }
    let v = s.write_in_session(&mut fs, "/vault/keys.pem", b"bad", 21);
    assert!(matches!(v, Err(GhostError::ExcludedPathForbidden(_))));
    let bg = s.attempt_background_persistence("qv-daemon", "autostart", 22);
    assert!(matches!(
        bg,
        Err(GhostError::BackgroundPersistenceDenied { .. })
    ));

    // 3. Abrupt reboot cleanup over remounted RusticFs.
    let pre = capture_live_baseline(&fs).expect("baseline");
    let abandoned = s.branch_id();
    let scratch = format!("{}/scratch.tmp", s.output_dir());
    s.write_in_session(&mut fs, &scratch, b"scratch", 23)
        .expect("scratch");
    drop(s);
    let mut fs = RusticFs::mount(fs.into_device()).expect("remount");
    assert!(fs.branch_ids().contains(&abandoned));
    let r = reconcile_ghost_after_reboot(&mut fs, &[abandoned], &pre).expect("reconcile");
    assert_eq!(r.reclaimed_branch_ids, vec![abandoned]);
    assert!(r.live_inventory_identical && r.startup_entries_identical && r.fsck_clean);
    assert!(fs.branch_ids().is_empty());

    // 4. Promote-to-installed refuses stale/temporary trial grants; requires fresh install grant.
    let (_, raw_pkg) = simple_pkg("quick-viewer", "1.0.0", "/opt/qv/bin", b"\x7fELF-qv1");
    let s3 = launch_g(&mut fs, 3, &native, grant.clone(), 30).expect("launch 3");
    let mut pm = PkgManager::new();
    let stale = install_grant(grant.grant_id, &raw_pkg, true, true, 10);
    let r_stale = promote_g(s3.clone(), &mut fs, &mut pm, &raw_pkg, &stale);
    assert_eq!(r_stale, Err(GhostError::StaleTrialGrantForbidden));
    let unconf = install_grant(901, &raw_pkg, false, false, 32);
    let r_unconf = promote_g(s3.clone(), &mut fs, &mut pm, &raw_pkg, &unconf);
    assert_eq!(r_unconf, Err(GhostError::FreshInstallPermissionsRequired));
    let fresh = install_grant(902, &raw_pkg, false, true, 33);
    let pr = promote_g(s3, &mut fs, &mut pm, &raw_pkg, &fresh).expect("promote");
    assert_eq!(
        (pr.receipt.name.as_str(), pr.fresh_grant_id),
        ("quick-viewer", 902)
    );
    assert!(fs.branch_ids().is_empty());
    assert_live(&fs, "/opt/qv/bin", b"\x7fELF-qv1");
}
