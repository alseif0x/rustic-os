// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#319` Offline Intelligence Packs (`rustic-ai-local`).

use rustic_ai_local::{
    AcceleratorRequirements, DeterministicActionKind, ExecutionProfile, LocalPackRunner,
    OFFLINE_PACKS_SCHEMA_V1, OfflinePackStore, PackCapability, PackDependency, PackError,
    PackInstallSource, PackManifest, PackProvenance, PackVersion, QualityMeasurement,
    RuntimeVersion, StoreConfig,
};
use rustic_crypto::{ed25519_public_from_seed, sha256};

const TRUSTED_SEED: [u8; 32] = [0x42; 32];
const UNTRUSTED_SEED: [u8; 32] = [0x99; 32];

fn make_quality_buckets() -> Vec<QualityMeasurement> {
    vec![
        QualityMeasurement {
            profile: ExecutionProfile::HostAssisted,
            benchmark_suite: String::from("rustic-host-eval-v1"),
            measured_latency_ms: 14,
            throughput_x10: 940,
            quality_score_pct: 91,
            hardware_note: String::from("Measured on x86_64 host CPU (AVX2, 8 threads)"),
            measured_not_estimated: true,
        },
        QualityMeasurement {
            profile: ExecutionProfile::LocalCpu,
            benchmark_suite: String::from("rustic-local-cpu-q8-v1"),
            measured_latency_ms: 48,
            throughput_x10: 320,
            quality_score_pct: 88,
            hardware_note: String::from("Measured on isolated local CPU guest (Q8_0, 2 vCPU)"),
            measured_not_estimated: true,
        },
        QualityMeasurement {
            profile: ExecutionProfile::Accelerator,
            benchmark_suite: String::from("rustic-accel-eval-v1"),
            measured_latency_ms: 9,
            throughput_x10: 1620,
            quality_score_pct: 91,
            hardware_note: String::from("Measured on optional local NPU/GPU backend"),
            measured_not_estimated: true,
        },
    ]
}

fn make_shared_tokenizer_dep() -> (PackDependency, Vec<u8>) {
    let payload = b"rustic-shared-tokenizer-bpe-q8-v1::vocab=4096::deterministic".to_vec();
    let dep = PackDependency {
        dep_id: String::from("dep-tokenizer-q8-v1"),
        version: PackVersion::new(1, 0, 0),
        sha256: sha256(&payload),
        download_bytes: payload.len() as u64,
        installed_bytes: 256 * 1024,
        ram_bytes: 8 * 1024 * 1024,
        license: String::from("Apache-2.0"),
    };
    (dep, payload)
}

#[allow(clippy::too_many_arguments)]
fn make_signed_pack(
    pack_id: &str,
    version: PackVersion,
    capability: PackCapability,
    required_runtime: RuntimeVersion,
    installed_bytes: u64,
    min_ram_bytes: u64,
    observed_ram_bytes: u64,
    shared_dependencies: Vec<PackDependency>,
    payload: &[u8],
    signing_seed: &[u8; 32],
) -> PackManifest {
    let mut manifest = PackManifest {
        pack_id: String::from(pack_id),
        version,
        capability,
        provenance: PackProvenance {
            author: String::from("RusticOS Local Intelligence Team"),
            source_uri: format!("https://packs.rusticos.local/{pack_id}/{version}"),
            weights_sha256: sha256(payload),
            build_id: format!("build-{pack_id}-{version}"),
        },
        required_runtime_version: required_runtime,
        supported_languages: vec![String::from("en"), String::from("es"), String::from("sv")],
        redistribution_license: String::from("Apache-2.0"),
        download_bytes: payload.len() as u64,
        installed_bytes,
        min_ram_bytes,
        observed_ram_bytes,
        cpu_supported: true,
        accelerator_requirements: AcceleratorRequirements::cpu_only(),
        expected_workload: format!("Offline local CPU workload for {capability}"),
        quality_measurements: make_quality_buckets(),
        shared_dependencies,
        signer_pubkey: [0u8; 32],
        signature: [0u8; 64],
    };
    manifest.sign(signing_seed);
    manifest
}

fn offline_store(available_ram_bytes: u64) -> OfflinePackStore {
    OfflinePackStore::new(StoreConfig {
        runtime_version: RuntimeVersion::new(5, 2, 0),
        available_ram_bytes,
        network_enabled: false,
        trusted_pubkeys: vec![ed25519_public_from_seed(&TRUSTED_SEED)],
    })
}

fn usb_source(name: &str) -> PackInstallSource {
    PackInstallSource::RemovableMedia {
        media_label: String::from("RUSTIC_USB_OFFLINE"),
        archive_path: format!("/media/usb/packs/{name}.rpack"),
    }
}

#[test]
fn install_signed_licensed_pack_from_removable_media_offline_and_run_tasks() {
    assert_eq!(OFFLINE_PACKS_SCHEMA_V1, "rustic-offline-packs-v1");
    let mut store = offline_store(512 * 1024 * 1024);
    let runner = LocalPackRunner::new();

    let (tok_dep, tok_payload) = make_shared_tokenizer_dep();
    let weights = b"Q8_0::language-pack-mini-v1::deterministic-fixture-weights".to_vec();
    let manifest = make_signed_pack(
        "pack-language-mini",
        PackVersion::new(1, 0, 0),
        PackCapability::Language,
        RuntimeVersion::new(5, 1, 0),
        2 * 1024 * 1024,
        32 * 1024 * 1024,
        48 * 1024 * 1024,
        vec![tok_dep.clone()],
        &weights,
        &TRUSTED_SEED,
    );

    // Quality buckets must stay strictly distinct across HostAssisted / LocalCpu / Accelerator.
    assert_eq!(manifest.profile_buckets_present(), [true, true, true]);
    assert_eq!(
        manifest.measurements_for(ExecutionProfile::LocalCpu).len(),
        1
    );
    assert_eq!(
        manifest
            .measurements_for(ExecutionProfile::HostAssisted)
            .len(),
        1
    );
    assert_eq!(
        manifest
            .measurements_for(ExecutionProfile::Accelerator)
            .len(),
        1
    );

    let source = usb_source("pack-language-mini-1.0.0");

    // Preflight MUST expose exact download, installed, shared-dep, footprint, and RAM BEFORE activation.
    let preflight = store.preflight_install(&manifest, &source, true);
    assert!(preflight.can_activate);
    assert!(preflight.signature_valid);
    assert!(preflight.runtime_compatible);
    assert!(preflight.ram_sufficient);
    assert!(preflight.license_accepted);
    assert!(preflight.network_allowed);
    assert_eq!(preflight.external_requests, 0);
    assert_eq!(
        preflight.accounting.download_bytes,
        manifest.download_bytes + tok_dep.download_bytes
    );
    assert_eq!(
        preflight.accounting.installed_unique_bytes,
        manifest.installed_bytes
    );
    assert_eq!(
        preflight.accounting.shared_dependency_bytes,
        tok_dep.installed_bytes
    );
    assert_eq!(
        preflight.accounting.min_ram_bytes,
        manifest.min_ram_bytes + tok_dep.ram_bytes
    );
    assert_eq!(
        preflight.accounting.observed_ram_bytes,
        manifest.observed_ram_bytes + tok_dep.ram_bytes
    );
    assert_eq!(
        preflight.accounting.total_footprint_bytes,
        preflight.accounting.installed_unique_bytes
            + preflight.accounting.shared_dependency_bytes
            + preflight.accounting.cache_bytes
    );

    // Install completely offline from removable media.
    let installed = store
        .install_from_bundle(
            manifest,
            source,
            &weights,
            vec![(tok_dep.dep_id.clone(), tok_payload)],
            true,
        )
        .expect("offline signed removable media install must succeed");
    assert_eq!(installed.manifest.pack_id, "pack-language-mini");
    assert_eq!(store.external_requests(), 0);
    assert_eq!(store.installed_pack_count(), 1);

    // Verify self-test and advertised local CPU task execution with zero external requests.
    let self_test = runner
        .run_self_test(&store, "pack-language-mini")
        .expect("self-test must pass");
    assert!(self_test.passed);
    assert!(self_test.digest_verified);
    assert!(self_test.signature_verified);
    assert_eq!(self_test.shared_deps_verified, 1);
    assert!(self_test.macs_executed > 0);
    assert!(self_test.offline_indicator);
    assert_eq!(self_test.external_requests, 0);

    let output = runner
        .execute_pack_task(
            &store,
            "pack-language-mini",
            "List files in /work and summarize welcome notes",
            Some("/work"),
        )
        .expect("installed offline pack must execute task locally");
    assert!(output.offline_indicator);
    assert_eq!(output.external_requests, 0);
    assert_eq!(output.profile_used, ExecutionProfile::LocalCpu);
    assert!(output.macs > 0);
    assert!(output.output_text.contains("local-cpu:language"));
}

#[test]
fn rejects_insufficient_ram_incompatible_runtime_tampered_crypto_and_interrupted_upgrade() {
    let mut store = offline_store(128 * 1024 * 1024);
    let runner = LocalPackRunner::new();

    let v1_weights = b"Q8_0::code-pack-v1.0.0::verified-payload".to_vec();
    let v1_manifest = make_signed_pack(
        "pack-code-local",
        PackVersion::new(1, 0, 0),
        PackCapability::Code,
        RuntimeVersion::new(5, 0, 0),
        1024 * 1024,
        24 * 1024 * 1024,
        32 * 1024 * 1024,
        vec![],
        &v1_weights,
        &TRUSTED_SEED,
    );
    store
        .install_from_bundle(
            v1_manifest.clone(),
            usb_source("pack-code-1.0.0"),
            &v1_weights,
            vec![],
            true,
        )
        .expect("baseline v1 install succeeds");

    // 1. Network acquisition while offline -> explicit refusal with zero cloud fallback.
    let net_err = store
        .install_from_bundle(
            v1_manifest.clone(),
            PackInstallSource::NetworkAcquisition {
                mirror_uri: String::from("https://mirror.example/packs"),
            },
            &v1_weights,
            vec![],
            true,
        )
        .expect_err("network acquisition must fail while offline");
    assert!(matches!(
        net_err,
        PackError::OfflinePackUnavailableNoCloudFallback {
            external_requests: 0,
            ..
        }
    ));

    // 2. Insufficient RAM -> explicit refusal, v1 remains active.
    let huge_weights = b"Q8_0::huge-model::payload".to_vec();
    let huge_manifest = make_signed_pack(
        "pack-huge-llm",
        PackVersion::new(1, 0, 0),
        PackCapability::Conversation,
        RuntimeVersion::new(5, 0, 0),
        4 * 1024 * 1024,
        256 * 1024 * 1024,
        512 * 1024 * 1024,
        vec![],
        &huge_weights,
        &TRUSTED_SEED,
    );
    let ram_err = store
        .install_from_bundle(
            huge_manifest,
            usb_source("pack-huge"),
            &huge_weights,
            vec![],
            true,
        )
        .expect_err("insufficient RAM must be rejected");
    assert!(matches!(ram_err, PackError::InsufficientRam { .. }));

    // 3. Incompatible runtime version -> explicit refusal.
    let future_manifest = make_signed_pack(
        "pack-future-runtime",
        PackVersion::new(2, 0, 0),
        PackCapability::Automation,
        RuntimeVersion::new(6, 0, 0),
        512 * 1024,
        8 * 1024 * 1024,
        16 * 1024 * 1024,
        vec![],
        &v1_weights,
        &TRUSTED_SEED,
    );
    let rt_err = store
        .install_from_bundle(
            future_manifest,
            usb_source("pack-future"),
            &v1_weights,
            vec![],
            true,
        )
        .expect_err("incompatible runtime must be rejected");
    assert!(matches!(rt_err, PackError::IncompatibleRuntime { .. }));

    // 4. Tampered Ed25519 signature -> rejected.
    let mut bad_sig_manifest = v1_manifest.clone();
    bad_sig_manifest.version = PackVersion::new(1, 1, 0);
    bad_sig_manifest.signature[0] ^= 0xff;
    let sig_err = store
        .install_from_bundle(
            bad_sig_manifest,
            usb_source("pack-bad-sig"),
            &v1_weights,
            vec![],
            true,
        )
        .expect_err("tampered Ed25519 signature must be rejected");
    assert_eq!(sig_err, PackError::InvalidSignature);

    // 5. Untrusted signing key -> rejected.
    let untrusted_manifest = make_signed_pack(
        "pack-untrusted",
        PackVersion::new(1, 0, 0),
        PackCapability::VisionOcr,
        RuntimeVersion::new(5, 0, 0),
        512 * 1024,
        8 * 1024 * 1024,
        16 * 1024 * 1024,
        vec![],
        &v1_weights,
        &UNTRUSTED_SEED,
    );
    let key_err = store
        .install_from_bundle(
            untrusted_manifest,
            usb_source("pack-untrusted"),
            &v1_weights,
            vec![],
            true,
        )
        .expect_err("untrusted signer must be rejected");
    assert_eq!(key_err, PackError::UntrustedSigner);

    // 6. Tampered weights SHA-256 during upgrade -> rejected, v1 stays active.
    let v2_weights = b"Q8_0::code-pack-v2.0.0::upgraded-verified-payload".to_vec();
    let v2_manifest = make_signed_pack(
        "pack-code-local",
        PackVersion::new(2, 0, 0),
        PackCapability::Code,
        RuntimeVersion::new(5, 1, 0),
        1024 * 1024,
        24 * 1024 * 1024,
        40 * 1024 * 1024,
        vec![],
        &v2_weights,
        &TRUSTED_SEED,
    );
    let mut corrupted_v2 = v2_weights.clone();
    corrupted_v2[4] ^= 0x55;
    let digest_err = store
        .install_from_bundle(
            v2_manifest.clone(),
            usb_source("pack-code-2.0.0-corrupt"),
            &corrupted_v2,
            vec![],
            true,
        )
        .expect_err("tampered payload digest must fail commit");
    assert!(matches!(
        digest_err,
        PackError::WeightsDigestMismatch { .. }
    ));
    assert_eq!(
        store
            .active_pack("pack-code-local")
            .unwrap()
            .manifest
            .version,
        PackVersion::new(1, 0, 0)
    );

    // 7. License refusal -> rejected.
    let lic_err = store
        .install_from_bundle(
            v2_manifest.clone(),
            usb_source("pack-code-2.0.0"),
            &v2_weights,
            vec![],
            false,
        )
        .expect_err("unaccepted license must be rejected");
    assert!(matches!(lic_err, PackError::LicenseNotAccepted { .. }));

    // 8. Unmeasured hardware-spec estimate -> rejected by manifest validation.
    let mut spec_guess_manifest = v2_manifest.clone();
    spec_guess_manifest.quality_measurements[0].measured_not_estimated = false;
    spec_guess_manifest.sign(&TRUSTED_SEED);
    let guess_err = store
        .install_from_bundle(
            spec_guess_manifest,
            usb_source("pack-spec-guess"),
            &v2_weights,
            vec![],
            true,
        )
        .expect_err("spec-estimated performance claims must be rejected");
    assert!(matches!(guess_err, PackError::InvalidManifest(_)));

    // 8b. CPU-unsupported pack -> explicit refusal.
    let mut gpu_only_manifest = v2_manifest.clone();
    gpu_only_manifest.pack_id = String::from("pack-gpu-only");
    gpu_only_manifest.cpu_supported = false;
    gpu_only_manifest.sign(&TRUSTED_SEED);
    let cpu_err = store
        .install_from_bundle(
            gpu_only_manifest,
            usb_source("pack-gpu-only"),
            &v2_weights,
            vec![],
            true,
        )
        .expect_err("cpu_supported == false must be rejected on CPU-only host");
    assert!(matches!(cpu_err, PackError::CpuUnsupported { .. }));

    // 8c. Tampered shared dependency payload SHA-256 -> explicit refusal.
    let (tok_dep, mut bad_tok_payload) = make_shared_tokenizer_dep();
    bad_tok_payload[0] ^= 0xff;
    let dep_pack_manifest = make_signed_pack(
        "pack-bad-dep",
        PackVersion::new(1, 0, 0),
        PackCapability::Language,
        RuntimeVersion::new(5, 0, 0),
        512 * 1024,
        8 * 1024 * 1024,
        16 * 1024 * 1024,
        vec![tok_dep.clone()],
        &v2_weights,
        &TRUSTED_SEED,
    );
    let dep_err = store
        .install_from_bundle(
            dep_pack_manifest,
            usb_source("pack-bad-dep"),
            &v2_weights,
            vec![(tok_dep.dep_id, bad_tok_payload)],
            true,
        )
        .expect_err("tampered shared dependency digest must be rejected");
    assert!(matches!(
        dep_err,
        PackError::DependencyDigestMismatch { .. }
    ));

    // 9. Interrupted upgrade staging + explicit rollback keeps v1.0.0 active & healthy.
    let staging_id = store
        .begin_staged_install(v2_manifest, usb_source("pack-code-2.0.0"), vec![], true)
        .expect("valid v2 staging begins");
    let partial = store
        .stage_chunk(staging_id, &v2_weights[..16])
        .expect("first chunk stages");
    assert!(!partial.complete);
    let commit_err = store
        .commit_staged(staging_id)
        .expect_err("interrupted transfer cannot commit");
    assert!(matches!(commit_err, PackError::InterruptedTransfer { .. }));

    let rollback = store
        .abort_and_rollback(staging_id)
        .expect("explicit rollback discards partial staging");
    assert_eq!(rollback.discarded_bytes, 16);
    assert_eq!(
        rollback.active_version_preserved,
        Some(PackVersion::new(1, 0, 0))
    );

    // Prior v1.0.0 pack remains active, passes self-test, and zero external requests occurred.
    let active = store.active_pack("pack-code-local").unwrap();
    assert_eq!(active.manifest.version, PackVersion::new(1, 0, 0));
    let st = runner.run_self_test(&store, "pack-code-local").unwrap();
    assert!(st.passed);
    assert_eq!(store.external_requests(), 0);
}

#[test]
fn shared_dependency_retention_selective_removal_memory_release_and_cache_cleanup() {
    let mut store = offline_store(512 * 1024 * 1024);
    let runner = LocalPackRunner::new();
    let (tok_dep, tok_payload) = make_shared_tokenizer_dep();

    let lang_weights = b"Q8_0::sibling-language-pack::weights-v1".to_vec();
    let lang_manifest = make_signed_pack(
        "pack-lang-sibling",
        PackVersion::new(1, 0, 0),
        PackCapability::Language,
        RuntimeVersion::new(5, 0, 0),
        1_500_000,
        16 * 1024 * 1024,
        24 * 1024 * 1024,
        vec![tok_dep.clone()],
        &lang_weights,
        &TRUSTED_SEED,
    );

    let conv_weights = b"Q8_0::sibling-conversation-pack::weights-v1".to_vec();
    let conv_manifest = make_signed_pack(
        "pack-conv-sibling",
        PackVersion::new(1, 0, 0),
        PackCapability::Conversation,
        RuntimeVersion::new(5, 0, 0),
        2_000_000,
        20 * 1024 * 1024,
        32 * 1024 * 1024,
        vec![tok_dep.clone()],
        &conv_weights,
        &TRUSTED_SEED,
    );

    // Install sibling #1 along with shared tokenizer dependency.
    store
        .install_from_bundle(
            lang_manifest.clone(),
            usb_source("pack-lang"),
            &lang_weights,
            vec![(tok_dep.dep_id.clone(), tok_payload)],
            true,
        )
        .expect("first sibling install succeeds");

    // Preflight sibling #2: shared dependency MUST be reused (not redownloaded or double-counted!).
    let preflight_second = store.preflight_install(&conv_manifest, &usb_source("pack-conv"), true);
    assert!(preflight_second.can_activate);
    assert_eq!(
        preflight_second.reused_shared_deps,
        vec![tok_dep.dep_id.clone()]
    );
    assert!(preflight_second.new_shared_deps.is_empty());
    assert_eq!(
        preflight_second.accounting.download_bytes,
        conv_manifest.download_bytes
    );
    assert_eq!(
        preflight_second.accounting.shared_dependency_bytes,
        tok_dep.installed_bytes
    );
    assert_eq!(preflight_second.accounting.shared_deps_reused_count, 1);

    // Install sibling #2 without re-supplying the already-installed shared dependency payload.
    store
        .install_from_bundle(
            conv_manifest.clone(),
            usb_source("pack-conv"),
            &conv_weights,
            vec![],
            true,
        )
        .expect("second sibling reuses installed shared dependency");

    let acc_both = store.storage_accounting();
    assert_eq!(
        acc_both.installed_unique_bytes,
        lang_manifest.installed_bytes + conv_manifest.installed_bytes
    );
    assert_eq!(acc_both.shared_dependency_bytes, tok_dep.installed_bytes);
    assert_eq!(acc_both.shared_deps_reused_count, 1);
    assert_eq!(
        acc_both.observed_ram_bytes,
        lang_manifest.observed_ram_bytes + conv_manifest.observed_ram_bytes + tok_dep.ram_bytes
    );

    let ram_before_removal = store.active_loaded_ram_bytes();

    // Remove first sibling -> shared dep retained for second sibling, private RAM released.
    let removal_1 = store
        .remove_pack("pack-lang-sibling")
        .expect("removing first sibling succeeds");
    assert_eq!(
        removal_1.released_ram_bytes,
        lang_manifest.observed_ram_bytes
    );
    assert!(removal_1.released_ram_bytes > 0);
    assert_eq!(removal_1.retained_shared_deps, vec![tok_dep.dep_id.clone()]);
    assert!(removal_1.orphaned_shared_deps.is_empty());
    assert_eq!(
        removal_1.reclaimed_storage_bytes,
        lang_manifest.installed_bytes
    );
    assert_eq!(
        removal_1.active_loaded_ram_bytes_after,
        ram_before_removal - lang_manifest.observed_ram_bytes
    );
    assert!(store.shared_dep_installed(&tok_dep.dep_id));
    assert_eq!(
        store.shared_dep_holders(&tok_dep.dep_id),
        Some(vec![String::from("pack-conv-sibling")])
    );

    // Remaining sibling still passes self-test and completes tasks cleanly offline.
    let st_sibling = runner
        .run_self_test(&store, "pack-conv-sibling")
        .expect("sibling pack remains healthy after first pack removal");
    assert!(st_sibling.passed);
    assert_eq!(st_sibling.shared_deps_verified, 1);

    // Remove second sibling -> private RAM + shared dep RAM released; dep becomes orphaned.
    let removal_2 = store
        .remove_pack("pack-conv-sibling")
        .expect("removing second sibling succeeds");
    assert_eq!(
        removal_2.released_ram_bytes,
        conv_manifest.observed_ram_bytes + tok_dep.ram_bytes
    );
    assert!(removal_2.retained_shared_deps.is_empty());
    assert_eq!(removal_2.orphaned_shared_deps, vec![tok_dep.dep_id.clone()]);
    assert_eq!(removal_2.active_loaded_ram_bytes_after, 0);
    assert_eq!(store.active_loaded_ram_bytes(), 0);

    // Explicit cache cleanup reclaims orphaned shared dependency storage and warm caches.
    let cleanup = store.cleanup_caches();
    assert_eq!(cleanup.reclaimed_orphan_dep_bytes, tok_dep.installed_bytes);
    assert!(cleanup.reclaimed_cache_bytes > 0);
    assert_eq!(cleanup.removed_orphan_deps, vec![tok_dep.dep_id.clone()]);
    assert_eq!(
        cleanup.total_reclaimed_bytes,
        cleanup.reclaimed_cache_bytes + cleanup.reclaimed_orphan_dep_bytes
    );
    assert!(!store.shared_dep_installed(&tok_dep.dep_id));

    let final_acc = store.storage_accounting();
    assert_eq!(final_acc.installed_unique_bytes, 0);
    assert_eq!(final_acc.shared_dependency_bytes, 0);
    assert_eq!(final_acc.cache_bytes, 0);
    assert_eq!(final_acc.total_footprint_bytes, 0);
    assert_eq!(final_acc.observed_ram_bytes, 0);
    assert_eq!(store.external_requests(), 0);
}

#[test]
fn zero_packs_preserves_accessibility_and_deterministic_actions_without_cloud_fallback() {
    let store = offline_store(256 * 1024 * 1024);
    let runner = LocalPackRunner::new();
    assert_eq!(store.installed_pack_count(), 0);

    let actions = [
        (DeterministicActionKind::HighContrastToggle, "enabled"),
        (
            DeterministicActionKind::ScreenReaderAnnounce,
            "Dialog opened",
        ),
        (
            DeterministicActionKind::KeyboardNavigationFocus,
            "button.confirm",
        ),
        (DeterministicActionKind::DeterministicFileLookup, "/work"),
        (DeterministicActionKind::SystemDiagnosticsSummary, ""),
    ];

    for (kind, arg) in actions {
        let out = runner.run_basic_deterministic_action(&store, kind, arg);
        assert!(out.succeeded, "action {kind:?} must work with zero packs");
        assert_eq!(out.packs_installed, 0);
        assert!(out.offline_indicator);
        assert_eq!(out.external_requests, 0);
        assert!(!out.output.is_empty());
    }

    // Requesting an uninstalled pack offline MUST fail explicitly with zero remote fallback.
    let err = runner
        .execute_pack_task(&store, "pack-voice-offline", "Read my message aloud", None)
        .expect_err("uninstalled pack must not fall back to cloud");
    assert!(matches!(
        err,
        PackError::OfflinePackUnavailableNoCloudFallback {
            external_requests: 0,
            ..
        }
    ));
    assert_eq!(store.external_requests(), 0);
}

#[test]
fn all_eight_capability_families_install_self_test_and_upgrade_atomically() {
    let mut store = offline_store(1024 * 1024 * 1024);
    let runner = LocalPackRunner::new();

    for (idx, cap) in PackCapability::ALL.iter().enumerate() {
        let pack_id = format!("pack-cap-{}", cap.as_str());
        let weights = format!("Q8_0::fixture::{pack_id}::v1::{idx}").into_bytes();
        let manifest = make_signed_pack(
            &pack_id,
            PackVersion::new(1, 0, 0),
            *cap,
            RuntimeVersion::new(5, 0, 0),
            512 * 1024,
            8 * 1024 * 1024,
            12 * 1024 * 1024,
            vec![],
            &weights,
            &TRUSTED_SEED,
        );
        store
            .install_from_bundle(manifest, usb_source(&pack_id), &weights, vec![], true)
            .expect("capability pack install succeeds");

        let st = runner.run_self_test(&store, &pack_id).unwrap();
        assert!(st.passed);
        assert_eq!(st.capability, *cap);

        let task = runner
            .execute_pack_task(&store, &pack_id, "Check /work diagnostics", Some("/work"))
            .unwrap();
        assert_eq!(task.capability, *cap);
        assert!(task.offline_indicator);
        assert_eq!(task.external_requests, 0);
    }

    assert_eq!(store.installed_pack_count(), 8);

    // Chunked atomic upgrade on one capability pack (`Automation` v1 -> v2).
    let v2_weights = b"Q8_0::fixture::pack-cap-automation::v2::upgraded-weights".to_vec();
    let v2_manifest = make_signed_pack(
        "pack-cap-automation",
        PackVersion::new(2, 0, 0),
        PackCapability::Automation,
        RuntimeVersion::new(5, 2, 0),
        600 * 1024,
        8 * 1024 * 1024,
        14 * 1024 * 1024,
        vec![],
        &v2_weights,
        &TRUSTED_SEED,
    );
    let sid = store
        .begin_staged_install(
            v2_manifest,
            usb_source("pack-cap-automation-2.0.0"),
            vec![],
            true,
        )
        .unwrap();
    let mid = v2_weights.len() / 2;
    assert!(!store.stage_chunk(sid, &v2_weights[..mid]).unwrap().complete);
    assert!(store.stage_chunk(sid, &v2_weights[mid..]).unwrap().complete);
    let upgraded = store.commit_staged(sid).unwrap();
    assert_eq!(upgraded.manifest.version, PackVersion::new(2, 0, 0));
    assert_eq!(store.external_requests(), 0);
}
