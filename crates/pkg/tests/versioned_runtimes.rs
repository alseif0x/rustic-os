// SPDX-License-Identifier: Apache-2.0
//! Tier-1 integration acceptance tests for Wave 5 / M138 (`#341` Versioned Native
//! Reverse-Compatibility Runtimes) in `rustic-pkg`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use rustic_crypto::curve25519::ed25519_public_from_seed;
use rustic_pkg::{
    AbiSpec, AppRuntimeRequirement, Arch, CompatibilityEvidenceKind, EndOfSupportPolicy,
    HostRuntimeEnv, PermissionMask, PinPolicy, ResolutionError, RuntimeDep, RuntimeError,
    RuntimeManifest, RuntimeProvenance, RuntimeResolver, RuntimeStore, RuntimeVersion,
    ServicingStatus, UnavailableReason, VERSIONED_RUNTIMES_SCHEMA, VersionRange,
    export_raw_user_data_offline, launcher_recognition_establishes_compat,
};
use sha2::{Digest, Sha256};

const PUBLISHER_SEED: [u8; 32] = [0x42; 32];
const UNTRUSTED_SEED: [u8; 32] = [0x99; 32];
const MIB: u64 = 1024 * 1024;

fn publisher_pubkey() -> [u8; 32] {
    ed25519_public_from_seed(&PUBLISHER_SEED)
}

fn ver(a: u32, b: u32, c: u32) -> RuntimeVersion {
    RuntimeVersion::new(a, b, c)
}

fn range(min: (u32, u32, u32), max: (u32, u32, u32)) -> VersionRange {
    VersionRange::inclusive(RuntimeVersion::from(min), RuntimeVersion::from(max))
}

struct ManifestBuilder<'a> {
    seed: &'a [u8; 32],
    id: &'a str,
    version: (u32, u32, u32),
    arch: Arch,
    abi: AbiSpec,
    deps: Vec<RuntimeDep>,
    apps: VersionRange,
    install_bytes: u64,
    download_bytes: u64,
    status: ServicingStatus,
    evidence: CompatibilityEvidenceKind,
    security_level: u32,
    payload: &'a [u8],
}

impl<'a> ManifestBuilder<'a> {
    fn native(id: &'a str, version: (u32, u32, u32), abi: AbiSpec, payload: &'a [u8]) -> Self {
        Self {
            seed: &PUBLISHER_SEED,
            id,
            version,
            arch: Arch::X86_64,
            abi,
            deps: vec![],
            apps: range((1, 0, 0), (9, 9, 9)),
            install_bytes: 8 * MIB,
            download_bytes: 4 * MIB,
            status: ServicingStatus::Active,
            evidence: CompatibilityEvidenceKind::NativeAbiVerified,
            security_level: 3,
            payload,
        }
    }

    fn with_arch(mut self, arch: Arch) -> Self {
        self.arch = arch;
        self
    }

    fn with_status(mut self, status: ServicingStatus) -> Self {
        self.status = status;
        self
    }

    fn with_ev(mut self, ev: CompatibilityEvidenceKind) -> Self {
        self.evidence = ev;
        self
    }

    fn register(mut self, resolver: &mut RuntimeResolver) -> RuntimeManifest {
        self.apps = range((0, 1, 0), (9, 9, 9));
        let payload = self.payload;
        let m = self.build();
        resolver
            .register_manifest(m.clone(), &[publisher_pubkey()], Some(payload))
            .unwrap();
        m
    }

    fn build(self) -> RuntimeManifest {
        let eos_policy = match self.status {
            ServicingStatus::EndOfSupportObsolete | ServicingStatus::Revoked => {
                EndOfSupportPolicy::hardened_obsolete(
                    Some("rustic-rt >= 2.0.0"),
                    "Obsolete or revoked runtime: offline open-format export available.",
                )
            }
            ServicingStatus::Active | ServicingStatus::SecurityMaintenance => {
                EndOfSupportPolicy::active_default(Some("rustic-rt >= 2.0.0"))
            }
        };
        let mut m = RuntimeManifest {
            schema_version: String::from(VERSIONED_RUNTIMES_SCHEMA),
            runtime_id: String::from(self.id),
            version: RuntimeVersion::from(self.version),
            arch: self.arch,
            abi: self.abi,
            dependencies: self.deps,
            supported_app_versions: self.apps,
            install_size_bytes: self.install_bytes,
            download_size_bytes: self.download_bytes,
            provenance: RuntimeProvenance::unsigned("rusticos.runtimes"),
            servicing_status: self.status,
            eos_policy,
            compatibility_evidence: self.evidence,
            security_level: self.security_level,
        };
        m.sign_manifest(self.seed, self.payload).unwrap();
        m
    }
}

fn simple_req(app_id: &str, runtime_id: &str) -> AppRuntimeRequirement {
    let res = format!("workspace:/home/user/apps/{app_id}");
    app_req(
        app_id,
        (1, 0, 0),
        runtime_id,
        range((1, 0, 0), (1, 9, 9)),
        &[(&res, "read")],
        &[],
        false,
    )
}

fn perm_mask(pairs: &[(&str, &str)]) -> PermissionMask {
    let mut mask = PermissionMask::new();
    for (res, act) in pairs {
        mask.grant(res, act)
            .expect("concrete ADR-0002 grant must succeed");
    }
    mask
}

fn standard_catalog() -> RuntimeResolver {
    let pk = [publisher_pubkey()];
    let mut resolver = RuntimeResolver::new();
    let mut libc = ManifestBuilder::native(
        "rustic-libc-compat",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV1,
        b"libc-compat-1.0.0-elf",
    );
    libc.install_bytes = 4 * MIB;
    libc.download_bytes = 2 * MIB;
    resolver
        .register_manifest(libc.build(), &pk, Some(b"libc-compat-1.0.0-elf"))
        .unwrap();

    let dep_libc = vec![RuntimeDep::new(
        "rustic-libc-compat",
        range((1, 0, 0), (1, 9, 9)),
    )];
    let specs = [
        (
            1u32,
            1u32,
            12u64,
            ServicingStatus::SecurityMaintenance,
            2u32,
        ),
        (1, 2, 14, ServicingStatus::Active, 3),
        (2, 0, 16, ServicingStatus::SecurityMaintenance, 3),
        (2, 1, 18, ServicingStatus::Active, 4),
    ];
    for (maj, min, inst_mib, status, sec) in specs {
        let abi = if maj == 1 {
            AbiSpec::RusticNativeAbiV1
        } else {
            AbiSpec::RusticNativeAbiV2
        };
        let payload = format!("rustic-rt-{maj}.{min}.0-image");
        let mut b = ManifestBuilder::native("rustic-rt", (maj, min, 0), abi, payload.as_bytes());
        b.deps = dep_libc.clone();
        b.apps = range((maj, 0, 0), (maj, 9, 9));
        b.install_bytes = inst_mib * MIB;
        b.download_bytes = (inst_mib / 2) * MIB;
        b.status = status;
        b.security_level = sec;
        resolver
            .register_manifest(b.build(), &pk, Some(payload.as_bytes()))
            .unwrap();
    }
    resolver
}

fn app_req(
    app_id: &str,
    app_version: (u32, u32, u32),
    runtime_id: &str,
    version_range: VersionRange,
    perms: &[(&str, &str)],
    devices: &[&str],
    requires_network: bool,
) -> AppRuntimeRequirement {
    let mask = perm_mask(perms);
    AppRuntimeRequirement {
        app_id: String::from(app_id),
        app_version: RuntimeVersion::from(app_version),
        runtime_id: String::from(runtime_id),
        version_range,
        required_evidence: CompatibilityEvidenceKind::NativeAbiVerified,
        current_installed_runtime: None,
        pin: None,
        requested_permissions: mask.clone(),
        granted_permissions: mask,
        requested_devices: devices.iter().map(|d| String::from(*d)).collect(),
        requires_network,
        user_data_dir: format!("/home/user/apps/{app_id}"),
    }
}

fn ledger_req() -> AppRuntimeRequirement {
    app_req(
        "app-ledger",
        (1, 4, 0),
        "rustic-rt",
        range((1, 0, 0), (1, 99, 99)),
        &[
            ("workspace:/home/user/apps/app-ledger", "read"),
            ("workspace:/home/user/apps/app-ledger", "write"),
        ],
        &["dev/ledger-hw-0"],
        false,
    )
}

fn notes_req() -> AppRuntimeRequirement {
    app_req(
        "app-notes",
        (2, 3, 0),
        "rustic-rt",
        range((2, 0, 0), (2, 99, 99)),
        &[
            ("workspace:/home/user/apps/app-notes", "read"),
            ("workspace:/home/user/apps/app-notes", "write"),
            ("net:https://sync.example.invalid", "connect"),
        ],
        &["dev/notes-stylus-0"],
        true,
    )
}

fn writer_req() -> AppRuntimeRequirement {
    app_req(
        "app-writer",
        (2, 5, 0),
        "rustic-rt",
        range((2, 0, 0), (2, 99, 99)),
        &[
            ("workspace:/home/user/apps/app-writer", "read"),
            ("workspace:/home/user/apps/app-writer", "write"),
        ],
        &[],
        false,
    )
}

/// Acceptance 1: Conflicting native runtimes (`app-ledger` -> `1.x`, `app-notes` -> `2.x`) plus a
/// sibling sharing `2.x`, host OS upgrade v5.0 -> v6.0, post-upgrade launch preserving digests and
/// independent permissions, strict per-app isolation, and anti-downgrade/anti-broadening guards.
#[test]
fn acceptance_1_conflicting_runtimes_host_upgrade_and_isolation() {
    let resolver = standard_catalog();
    let host_v5 = HostRuntimeEnv::default_x86_64(ver(5, 0, 0), vec![publisher_pubkey()]);
    let mut store = RuntimeStore::new(host_v5);

    // DownloadPreview before app-ledger install.
    let l_req = ledger_req();
    let l_preview = store.preview_app_install(&resolver, &l_req).unwrap();
    assert_eq!(l_preview.target_version, ver(1, 2, 0));
    assert_eq!(l_preview.missing_runtimes.len(), 2);
    assert_eq!(l_preview.total_download_bytes, 9 * MIB);
    assert_eq!(l_preview.storage_delta_bytes, 18 * MIB);
    assert!(!l_preview.permissions_broadened);

    let ledger = store.install_app(&resolver, l_req, 512 * 1024).unwrap();
    assert_eq!(ledger.bound_runtime.1, ver(1, 2, 0));
    let ledger_digest = store
        .write_app_user_data("app-ledger", "books/q4.ledger", b"salary +5000\n".to_vec())
        .unwrap();

    // DownloadPreview for app-notes recognizes already-installed shared rustic-libc-compat.
    let n_req = notes_req();
    let n_preview = store.preview_app_install(&resolver, &n_req).unwrap();
    assert_eq!(n_preview.target_version, ver(2, 1, 0));
    assert_eq!(
        n_preview.already_installed_shared,
        vec![(String::from("rustic-libc-compat"), ver(1, 0, 0))]
    );
    assert_eq!(n_preview.total_download_bytes, 9 * MIB);
    assert_eq!(n_preview.storage_delta_bytes, 18 * MIB);

    let notes = store.install_app(&resolver, n_req, 768 * 1024).unwrap();
    let notes_digest = store
        .write_app_user_data(
            "app-notes",
            "journal/m138.md",
            b"# Isolated Notes\n".to_vec(),
        )
        .unwrap();

    // Sibling app-writer shares rustic-rt@2.1.0 with zero additional download/storage delta.
    let w_req = writer_req();
    let w_preview = store.preview_app_install(&resolver, &w_req).unwrap();
    assert!(w_preview.missing_runtimes.is_empty());
    assert_eq!(w_preview.total_download_bytes, 0);
    assert_eq!(w_preview.storage_delta_bytes, 0);

    let writer = store.install_app(&resolver, w_req, 640 * 1024).unwrap();
    let writer_digest = store
        .write_app_user_data("app-writer", "drafts/ch1.txt", b"Chapter 1\n".to_vec())
        .unwrap();

    // Verify strict per-app state, device, cred, network, and writable-dir isolation.
    let (li, ni, wi) = (
        &ledger.sandbox.isolation,
        &notes.sandbox.isolation,
        &writer.sandbox.isolation,
    );
    assert!(li.per_app_isolated && ni.per_app_isolated && wi.per_app_isolated);
    assert_eq!(ni.runtime_mount_dir, wi.runtime_mount_dir);
    assert!(li.verify_isolated_from(ni) && ni.verify_isolated_from(wi));
    assert!(ni.network_allowed && !li.network_allowed);

    // Upgrade Host OS v5.0 -> v6.0 and confirm silent host downgrade is blocked.
    let up = store
        .upgrade_host_os(
            ver(6, 0, 0),
            vec![AbiSpec::RusticNativeAbiV1, AbiSpec::RusticNativeAbiV2],
        )
        .unwrap();
    assert!(up.all_user_data_digests_preserved);
    assert!(up.all_permissions_preserved);
    assert_eq!(
        store.upgrade_host_os(ver(5, 0, 0), vec![AbiSpec::RusticNativeAbiV1]),
        Err(RuntimeError::HostDowngradeForbidden)
    );

    // Launch all apps after v6.0 upgrade and verify digests, permissions, and isolation.
    let l_run = store.start_app("app-ledger", &resolver, None).unwrap();
    let n_run = store.start_app("app-notes", &resolver, None).unwrap();
    let w_run = store.start_app("app-writer", &resolver, None).unwrap();
    assert_eq!(l_run.host_os_version, ver(6, 0, 0));
    assert_eq!(n_run.host_os_version, ver(6, 0, 0));
    assert_eq!(l_run.runtime_version, ver(1, 2, 0));
    assert_eq!(n_run.runtime_version, ver(2, 1, 0));
    assert_eq!(l_run.user_data_sha256, ledger_digest);
    assert_eq!(n_run.user_data_sha256, notes_digest);
    assert_eq!(w_run.user_data_sha256, writer_digest);
    assert_eq!(
        l_run.sandbox.effective_permissions,
        ledger.sandbox.effective_permissions
    );
    assert_eq!(
        n_run.sandbox.effective_permissions,
        notes.sandbox.effective_permissions
    );
    assert_ne!(
        l_run.sandbox.effective_permissions,
        n_run.sandbox.effective_permissions
    );
    assert!(!l_run.sandbox.permissions_broadened && !n_run.sandbox.permissions_broadened);

    // Silent runtime downgrade forbidden when catalog only has 1.1.0 while app is on 1.2.0.
    let pk = [publisher_pubkey()];
    let mut stale = RuntimeResolver::new();
    for (id, v) in [
        ("rustic-libc-compat", ver(1, 0, 0)),
        ("rustic-rt", ver(1, 1, 0)),
    ] {
        stale
            .register_manifest(resolver.get_manifest(id, v).unwrap().clone(), &pk, None)
            .unwrap();
    }
    let mut downgrade = ledger_req();
    downgrade.current_installed_runtime = Some(ver(1, 2, 0));
    assert_eq!(
        stale.resolve(&downgrade, store.host(), &BTreeSet::new()),
        Err(ResolutionError::SilentDowngradeForbidden {
            current: ver(1, 2, 0),
            candidate: ver(1, 1, 0),
        })
    );

    // Permission broadening & coarse ADR-0002 scopes rejected fail-closed.
    let mut broadened = ledger_req();
    broadened
        .granted_permissions
        .grant("net:https://evil.example.invalid", "connect")
        .unwrap();
    assert!(matches!(
        resolver.resolve(&broadened, store.host(), &BTreeSet::new()),
        Err(ResolutionError::PermissionBroadeningForbidden { .. })
    ));
    let mut bad = PermissionMask::new();
    for (r, a) in [("workspace:/home/user", "*"), ("/vault/keys", "read")] {
        assert_eq!(bad.grant(r, a), Err(RuntimeError::InvalidPermissionScope));
    }
}

/// Acceptance 2: Unavailable runtime, revoked release, obsolete EOS runtime (restricted + export),
/// incompatible architecture (`Aarch64` on `X86_64`), and launcher-recognition-only manifest ->
/// clear diagnosis, launcher recognition rejected, and safe offline export without executing runtime.
#[test]
fn acceptance_2_unavailable_revoked_obsolete_arch_and_launcher_only_with_offline_export() {
    assert!(!launcher_recognition_establishes_compat());
    assert!(!CompatibilityEvidenceKind::launcher_recognition_establishes_compat());

    let mut resolver = standard_catalog();
    let host = HostRuntimeEnv::default_x86_64(ver(6, 0, 0), vec![publisher_pubkey()]);
    let mut store = RuntimeStore::new(host.clone());

    ManifestBuilder::native(
        "rustic-revoked-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV1,
        b"revoked",
    )
    .with_status(ServicingStatus::Revoked)
    .register(&mut resolver);
    ManifestBuilder::native(
        "rustic-eos-rt",
        (0, 9, 0),
        AbiSpec::RusticNativeAbiV1,
        b"eos",
    )
    .with_status(ServicingStatus::EndOfSupportObsolete)
    .register(&mut resolver);
    ManifestBuilder::native(
        "rustic-arm-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV2,
        b"arm64",
    )
    .with_arch(Arch::Aarch64)
    .register(&mut resolver);
    let launcher_m = ManifestBuilder::native(
        "rustic-launcher-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV2,
        b"launcher",
    )
    .with_ev(CompatibilityEvidenceKind::LauncherRecognitionOnly)
    .register(&mut resolver);
    assert!(!launcher_m.launcher_recognition_establishes_compat());

    let mut raw_files = BTreeMap::new();
    raw_files.insert(String::from("data/records.csv"), b"id,val\n1,99\n".to_vec());

    // 2a. Unavailable runtime + offline export without running runtime.
    let miss_req = simple_req("app-missing", "rustic-missing-rt");
    let miss_err = resolver
        .resolve(&miss_req, &host, &BTreeSet::new())
        .unwrap_err();
    let miss_diag = miss_err.diagnosis().unwrap();
    assert_eq!(miss_diag.reason, UnavailableReason::UnavailableRuntime);
    assert!(!miss_diag.offline_export.executes_runtime);
    let miss_exp =
        export_raw_user_data_offline("app-missing", &miss_diag.offline_export, &raw_files).unwrap();
    assert!(!miss_exp.runtime_executed);
    assert_eq!(miss_exp.file_count, 1);

    // 2b. Revoked release (direct resolution AND post-install revocation with store offline export).
    let rev_req = simple_req("app-revoked", "rustic-revoked-rt");
    let rev_diag = resolver
        .resolve(&rev_req, &host, &BTreeSet::new())
        .unwrap_err()
        .diagnosis()
        .unwrap()
        .clone();
    assert_eq!(rev_diag.reason, UnavailableReason::RevokedRelease);
    assert!(!rev_diag.offline_export.executes_runtime);

    store
        .install_app(&resolver, ledger_req(), 256 * 1024)
        .unwrap();
    store
        .write_app_user_data("app-ledger", "export.txt", b"intact-after-revoke".to_vec())
        .unwrap();
    ManifestBuilder::native(
        "rustic-rt",
        (1, 2, 0),
        AbiSpec::RusticNativeAbiV1,
        b"revoked-1.2",
    )
    .with_status(ServicingStatus::Revoked)
    .register(&mut resolver);
    let post_rev = store
        .start_app("app-ledger", &resolver, None)
        .unwrap_err()
        .diagnosis()
        .unwrap()
        .clone();
    assert_eq!(post_rev.reason, UnavailableReason::RevokedRelease);
    let rev_export = store
        .export_app_data_offline("app-ledger", &post_rev.offline_export)
        .unwrap();
    assert!(!rev_export.runtime_executed);
    assert_eq!(
        rev_export.exported_files.get("export.txt"),
        Some(&b"intact-after-revoke".to_vec())
    );

    // 2c. Obsolete EOS runtime -> hardened restrictions + ObsoleteRuntimeRestricted + offline export.
    let eos_req = app_req(
        "app-old-cad",
        (0, 8, 0),
        "rustic-eos-rt",
        range((0, 1, 0), (0, 99, 99)),
        &[("workspace:/home/user/apps/app-old-cad", "read")],
        &["dev/usb-raw-0"],
        true,
    );
    let eos_res = resolver.resolve(&eos_req, &host, &BTreeSet::new()).unwrap();
    let r = &eos_res.sandbox.restrictions;
    assert!(r.network_restricted && r.device_passthrough_restricted);
    assert!(r.readonly_runtime_mount && r.offline_export_offered);
    assert!(!eos_res.sandbox.isolation.network_allowed);
    assert!(eos_res.sandbox.isolation.device_allowlist.is_empty());
    let eos_diag = eos_res.eos_diagnosis.unwrap();
    assert_eq!(
        eos_diag.reason,
        UnavailableReason::ObsoleteRuntimeRestricted
    );
    assert!(!eos_diag.offline_export.executes_runtime);

    let mut strict_host = host.clone();
    strict_host.block_obsolete_launch = true;
    assert_eq!(
        resolver
            .resolve(&eos_req, &strict_host, &BTreeSet::new())
            .unwrap_err()
            .diagnosis()
            .unwrap()
            .reason,
        UnavailableReason::ObsoleteRuntimeRestricted
    );

    // 2d. Incompatible architecture (`Aarch64` on `X86_64`) + offline export.
    let arm_req = simple_req("app-arm", "rustic-arm-rt");
    let arm_diag = resolver
        .resolve(&arm_req, &host, &BTreeSet::new())
        .unwrap_err()
        .diagnosis()
        .unwrap()
        .clone();
    assert_eq!(arm_diag.reason, UnavailableReason::IncompatibleArchitecture);
    let arm_exp =
        export_raw_user_data_offline("app-arm", &arm_diag.offline_export, &raw_files).unwrap();
    assert!(!arm_exp.runtime_executed);

    // 2e. Launcher-recognition-only manifest rejected as compatibility proof + offline export.
    let l_req = simple_req("app-launcher", "rustic-launcher-rt");
    let l_err = resolver
        .resolve(&l_req, &host, &BTreeSet::new())
        .unwrap_err();
    assert!(matches!(
        l_err,
        ResolutionError::LauncherRecognitionNotCompatibility { .. }
    ));
    let l_diag = l_err.diagnosis().unwrap();
    assert_eq!(
        l_diag.reason,
        UnavailableReason::LauncherRecognitionRejected
    );
    let l_exp =
        export_raw_user_data_offline("app-launcher", &l_diag.offline_export, &raw_files).unwrap();
    assert!(!l_exp.runtime_executed);
}

/// Acceptance 3: Policy-bounded pinning, failed-migration rollback preserving original app data
/// byte-identically, app removal keeping surviving apps intact, safe orphan GC reclaiming ONLY
/// unreferenced runtimes, and storage/latency/cleanup metrics.
#[test]
fn acceptance_3_pinning_failed_migration_rollback_removal_gc_and_metrics() {
    let pk = [publisher_pubkey()];
    let mut resolver = standard_catalog();
    let mut rev_1_3 = ManifestBuilder::native(
        "rustic-rt",
        (1, 3, 0),
        AbiSpec::RusticNativeAbiV1,
        b"revoked-1.3",
    );
    rev_1_3.apps = range((1, 0, 0), (1, 9, 9));
    rev_1_3.status = ServicingStatus::Revoked;
    resolver
        .register_manifest(rev_1_3.build(), &pk, Some(b"revoked-1.3"))
        .unwrap();

    let host = HostRuntimeEnv::default_x86_64(ver(5, 0, 0), vec![publisher_pubkey()]);
    let mut store = RuntimeStore::new(host.clone());

    // Pinning SecurityMaintenance 1.1.0 within security floor succeeds; below floor or Revoked fails.
    let mut pinned = ledger_req();
    pinned.pin = Some(PinPolicy::new(ver(1, 1, 0), "audit baseline", 2));
    let pin_res = resolver.resolve(&pinned, &host, &BTreeSet::new()).unwrap();
    assert!(pin_res.pinned);
    assert_eq!(pin_res.manifest.version, ver(1, 1, 0));

    let mut floor_fail = ledger_req();
    floor_fail.pin = Some(PinPolicy::new(ver(1, 1, 0), "strict floor", 3));
    assert_eq!(
        resolver.resolve(&floor_fail, &host, &BTreeSet::new()),
        Err(ResolutionError::PinViolatesSecurityFloor {
            runtime_id: String::from("rustic-rt"),
            version: ver(1, 1, 0),
            required_floor: 3,
            actual_level: 2,
        })
    );

    let mut rev_pin = ledger_req();
    rev_pin.pin = Some(PinPolicy::new(ver(1, 3, 0), "revoked", 1));
    assert!(matches!(
        resolver.resolve(&rev_pin, &host, &BTreeSet::new()),
        Err(ResolutionError::PinRejectedRevoked { .. })
    ));

    // Install pinned app-ledger (1.1.0) + sibling app-notes (2.1.0) + app-writer (2.1.0).
    store.install_app(&resolver, pinned, 400 * 1024).unwrap();
    store
        .install_app(&resolver, notes_req(), 600 * 1024)
        .unwrap();
    store
        .install_app(&resolver, writer_req(), 500 * 1024)
        .unwrap();

    let orig_bytes = b"ORIGINAL-LEDGER-DATA-BYTE-EXACT".to_vec();
    let pre_digest = store
        .write_app_user_data("app-ledger", "main.db", orig_bytes.clone())
        .unwrap();
    let notes_digest = store
        .write_app_user_data("app-notes", "notes.md", b"Surviving notes".to_vec())
        .unwrap();
    let writer_digest = store
        .write_app_user_data("app-writer", "book.md", b"Surviving book".to_vec())
        .unwrap();

    // Failed migration rollback keeps original data byte-identical.
    let rb = store
        .simulate_failed_migration_and_rollback(
            "app-ledger",
            ver(2, 0, 0),
            "main.db",
            b"CORRUPTED-MIGRATION".to_vec(),
            "schema conversion error",
        )
        .unwrap();
    assert!(rb.rolled_back && rb.data_byte_identical);
    assert_eq!(rb.pre_migration_sha256, pre_digest);
    assert_eq!(rb.post_rollback_sha256, pre_digest);
    assert_eq!(rb.restored_version, ver(1, 4, 0));
    assert_eq!(
        store.read_app_user_data("app-ledger", "main.db").unwrap(),
        orig_bytes.as_slice()
    );

    // Host rollback_to_previous_host_or_app restores previous host OS cleanly.
    let up = store
        .upgrade_host_os(
            ver(6, 0, 0),
            vec![AbiSpec::RusticNativeAbiV1, AbiSpec::RusticNativeAbiV2],
        )
        .unwrap();
    store
        .rollback_to_previous_host_or_app(&up.snapshot_id)
        .unwrap();
    assert_eq!(store.host().host_os_version, ver(5, 0, 0));

    // Shared bytes counted ONCE before removal (12 + 18 + 4 = 34 MiB).
    let before = store.metrics_report();
    assert_eq!(before.shared_storage_bytes, 34 * MIB);
    assert_eq!(before.total_refcount, 6);

    // Remove app-ledger -> ONLY rustic-rt@1.1.0 orphaned; GC reclaims 12 MiB without breaking notes/writer.
    let orphans = store.remove_app("app-ledger").unwrap();
    assert_eq!(orphans, vec![(String::from("rustic-rt"), ver(1, 1, 0))]);
    let gc = store.gc_unreferenced_runtimes();
    assert_eq!(
        gc.removed_runtimes,
        vec![(String::from("rustic-rt"), ver(1, 1, 0))]
    );
    assert_eq!(gc.reclaimed_bytes, 12 * MIB);
    assert!(gc.surviving_apps_intact);
    assert_eq!(gc.retained_runtimes.len(), 2);

    let t0 = Instant::now();
    let n_run = store
        .start_app(
            "app-notes",
            &resolver,
            Some(t0.elapsed().as_micros().max(1) as u64),
        )
        .unwrap();
    let w_run = store.start_app("app-writer", &resolver, None).unwrap();
    assert_eq!(n_run.user_data_sha256, notes_digest);
    assert_eq!(w_run.user_data_sha256, writer_digest);

    let after = store.metrics_report();
    assert_eq!(after.shared_storage_bytes, 22 * MIB);
    assert_eq!(after.reclaimed_bytes_after_gc, 12 * MIB);
    assert!(after.unique_app_storage_bytes > (600 + 500) * 1024);
    assert!(after.launch_latency_us > 0);
    assert!(after.tested_support_window.contains("rustic-rt@2.1.0"));
}

/// Acceptance 4: Strict native vs guest compatibility evidence separation and Ed25519 + SHA-256
/// provenance verification rejecting tampered manifests, payloads, and untrusted signers.
#[test]
fn acceptance_4_native_vs_guest_evidence_separation_and_ed25519_tamper_rejection() {
    let pk = [publisher_pubkey()];
    let mut resolver = RuntimeResolver::new();
    let host_native = HostRuntimeEnv::default_x86_64(ver(6, 0, 0), vec![publisher_pubkey()]);

    let native_m = ManifestBuilder::native(
        "rustic-native-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV2,
        b"native-bytes",
    )
    .register(&mut resolver);
    let guest_m = ManifestBuilder::native(
        "rustic-guest-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV2,
        b"guest-bytes",
    )
    .with_ev(CompatibilityEvidenceKind::GuestDomainAdapter)
    .register(&mut resolver);
    ManifestBuilder::native(
        "rustic-launcher-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV2,
        b"launcher-bytes",
    )
    .with_ev(CompatibilityEvidenceKind::LauncherRecognitionOnly)
    .register(&mut resolver);

    let ev = resolver.evidence_report();
    assert!(ev.native_and_guest_strictly_separated);
    assert!(!ev.launcher_recognition_establishes_compat);
    assert_eq!(ev.native_abi_verified.len(), 1);
    assert_eq!(ev.guest_domain_adapters.len(), 1);
    assert_eq!(ev.launcher_recognition_only.len(), 1);

    // NativeAbiVerified requirement rejects GuestDomainAdapter.
    let mut req = simple_req("app-native-only", "rustic-guest-rt");
    let err = resolver
        .resolve(&req, &host_native, &BTreeSet::new())
        .unwrap_err();
    assert!(matches!(
        err,
        ResolutionError::EvidenceClassMismatch {
            expected: CompatibilityEvidenceKind::NativeAbiVerified,
            found: CompatibilityEvidenceKind::GuestDomainAdapter,
            ..
        }
    ));

    // GuestDomainAdapter succeeds ONLY when both app and host explicitly opt in.
    req.required_evidence = CompatibilityEvidenceKind::GuestDomainAdapter;
    assert!(matches!(
        resolver.resolve(&req, &host_native, &BTreeSet::new()),
        Err(ResolutionError::EvidenceClassMismatch { .. })
    ));
    let mut host_guest = host_native;
    host_guest.allow_guest_adapters = true;
    let guest_res = resolver
        .resolve(&req, &host_guest, &BTreeSet::new())
        .unwrap();
    assert_eq!(
        guest_res.manifest.compatibility_evidence,
        CompatibilityEvidenceKind::GuestDomainAdapter
    );

    // Ed25519 + SHA-256 tamper rejection.
    native_m
        .verify_provenance(&pk, Some(b"native-bytes"))
        .unwrap();

    let mut untrusted = ManifestBuilder::native(
        "rustic-rogue-rt",
        (1, 0, 0),
        AbiSpec::RusticNativeAbiV2,
        b"rogue",
    );
    untrusted.seed = &UNTRUSTED_SEED;
    assert_eq!(
        untrusted.build().verify_provenance(&pk, Some(b"rogue")),
        Err(RuntimeError::UntrustedSigner)
    );

    let mut bad_ver = native_m.clone();
    bad_ver.version = ver(9, 9, 9);
    assert_eq!(
        bad_ver.verify_provenance(&pk, None),
        Err(RuntimeError::ManifestDigestMismatch)
    );

    let mut forged = guest_m;
    forged.compatibility_evidence = CompatibilityEvidenceKind::NativeAbiVerified;
    forged.provenance.manifest_sha256 = Sha256::digest(forged.canonical_signing_bytes()).into();
    assert_eq!(
        forged.verify_provenance(&pk, None),
        Err(RuntimeError::InvalidSignature)
    );

    let mut bad_sig = native_m.clone();
    bad_sig.provenance.signature[0] ^= 0x01;
    assert_eq!(
        bad_sig.verify_provenance(&pk, Some(b"native-bytes")),
        Err(RuntimeError::InvalidSignature)
    );

    assert_eq!(
        native_m.verify_provenance(&pk, Some(b"native-bytez")),
        Err(RuntimeError::ContentDigestMismatch)
    );

    let mut bad_schema = native_m;
    bad_schema.schema_version = String::from("rustic-versioned-runtimes-v999");
    assert_eq!(
        bad_schema.verify_provenance(&pk, None),
        Err(RuntimeError::UnsupportedSchemaVersion)
    );
}
