// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#343` RO-VMO Resource Exchange (`rustic-continuum`,
//! 0% AI Clean Edition safe).

use rustic_continuum::resource_exchange::{
    BrokerConfig, ClientId, ExchangeError, IsolationEvidenceKind, LeaseRequest, LeaseState,
    LicenseClass, PrivacyPolicy, RESOURCE_EXCHANGE_SCHEMA_V1, ResourceExchangeBroker, ResourceKind,
    ResourceRegistration, ResourceVersion, RoVmoLifecycle, SharingMode, SpaceId, TrustDomain,
    benchmark_five_clients_vs_isolated,
};

fn base_reg(
    key: &str,
    version: u32,
    kind: ResourceKind,
    space: SpaceId,
    logical_ram_bytes: u64,
    storage_bytes: u64,
    payload: &[u8],
) -> ResourceRegistration {
    ResourceRegistration {
        resource_key: String::from(key),
        version: ResourceVersion(version),
        kind,
        backend: String::from("cpu-ro-vmo"),
        trust_domain: TrustDomain::WorkspaceSpace(space),
        owner_space: space,
        license: LicenseClass::LocalSharedPermitted,
        privacy_policy: PrivacyPolicy::SpaceScopedImmutable,
        immutable_verified: true,
        shared_service_sandbox_verified: false,
        logical_ram_bytes,
        storage_bytes,
        payload: payload.to_vec(),
    }
}

#[test]
fn five_client_benchmark_proves_ram_and_storage_savings_with_honest_overhead() {
    let report =
        benchmark_five_clients_vs_isolated().expect("5-client RO-VMO benchmark must succeed");
    assert_eq!(report.schema_version, RESOURCE_EXCHANGE_SCHEMA_V1);
    assert!(report.zero_private_leaks_verified);
    assert_eq!(report.post_cleanup_refcount, 0);

    // Both immutable asset (Font) and ModelWeights are evaluated separately.
    assert_eq!(report.immutable_asset.resource_kind, ResourceKind::Font);
    assert_eq!(report.immutable_asset.client_count, 5);
    assert_eq!(
        report.immutable_asset.isolation_evidence,
        IsolationEvidenceKind::ImmutableReadOnlyDataMapping
    );
    assert!(report.immutable_asset.overhead_bytes > 0);
    assert!(report.immutable_asset.broker_ipc_overhead_us > 0);
    assert!(report.immutable_asset.saved_ram_bytes > 0);
    assert!(report.immutable_asset.saved_storage_bytes > 0);
    assert!(
        report.immutable_asset.shared_total_ram_bytes
            < report.immutable_asset.isolated_total_ram_bytes
    );
    assert!(report.immutable_asset.shared_latency_us < report.immutable_asset.isolated_latency_us);

    assert_eq!(
        report.model_weights.resource_kind,
        ResourceKind::ModelWeights
    );
    assert_eq!(report.model_weights.client_count, 5);
    assert_eq!(
        report.model_weights.isolation_evidence,
        IsolationEvidenceKind::ImmutableReadOnlyDataMapping
    );
    assert!(report.model_weights.overhead_bytes > 0);
    assert!(report.model_weights.broker_ipc_overhead_us > 0);
    assert!(report.model_weights.saved_ram_bytes > 0);
    assert!(report.model_weights.saved_storage_bytes > 0);
    assert!(
        report.model_weights.shared_total_ram_bytes < report.model_weights.isolated_total_ram_bytes
    );

    // Combined totals account for overhead honestly without hiding it.
    assert_eq!(
        report.total_overhead_bytes,
        report.immutable_asset.overhead_bytes + report.model_weights.overhead_bytes
    );
    assert_eq!(
        report.total_saved_ram_bytes,
        report.total_isolated_ram_bytes - report.total_shared_ram_bytes
    );
    assert!(report.total_saved_ram_bytes > 250 * 1024 * 1024);
    assert!(report.total_saved_storage_bytes > 250 * 1024 * 1024);
}

#[test]
fn zero_private_marker_leakage_cross_space_denial_and_isolated_fallbacks() {
    let mut broker = ResourceExchangeBroker::new(BrokerConfig::strict_default());
    let space_a = SpaceId(10);
    let space_b = SpaceId(20);
    let domain_a = TrustDomain::WorkspaceSpace(space_a);
    let domain_b = TrustDomain::WorkspaceSpace(space_b);

    broker
        .register_resource(base_reg(
            "weights:space-a-shared",
            1,
            ResourceKind::ModelWeights,
            space_a,
            32 * 1024 * 1024,
            30 * 1024 * 1024,
            b"RO_VMO::IMMUTABLE_WEIGHTS::SPACE_A::V1",
        ))
        .unwrap();

    // Seed 5 clients in Space A, each with 5 distinct private markers (25 total).
    let mut leases = Vec::new();
    for i in 1..=5u64 {
        let cid = ClientId(i);
        broker.register_client(cid, space_a, domain_a);
        let lease = broker
            .acquire_lease(LeaseRequest {
                client_id: cid,
                client_space: space_a,
                client_domain: domain_a,
                resource_key: String::from("weights:space-a-shared"),
                requested_mode: SharingMode::ReadOnlyMapping,
                now_tick: 100,
            })
            .unwrap();
        assert_eq!(lease.mode, SharingMode::ReadOnlyMapping);
        assert_eq!(
            lease.isolation_evidence,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping
        );

        let prompt = format!("SECRET_PROMPT_MARKER_C{i}_9981");
        let kv = format!("SECRET_KV_CACHE_MARKER_C{i}_7723");
        let pbuf = format!("SECRET_PRIVATE_BUF_MARKER_C{i}_4419");
        let cred = format!("SECRET_CREDENTIAL_MARKER_C{i}_2207");
        let diag = format!("SECRET_DIAGNOSTIC_MARKER_C{i}_5512");

        let out = broker
            .execute_isolated_client_work(
                lease.lease_id,
                &prompt,
                kv.as_bytes(),
                pbuf.as_bytes(),
                &cred,
                &diag,
                105,
            )
            .unwrap();
        assert!(!out.contains(&prompt));
        assert!(!out.contains(&cred));
        leases.push(lease);
    }

    // Audit all 25 private markers across RO-VMO pages, broker diagnostics, and sibling arenas.
    let audit = broker.audit_zero_leakage();
    assert!(audit.clean);
    assert_eq!(audit.audited_clients, 5);
    assert_eq!(audit.audited_markers, 25);
    assert_eq!(audit.shared_page_leaks, 0);
    assert_eq!(audit.cross_client_output_leaks, 0);
    assert_eq!(audit.cross_client_diagnostic_leaks, 0);
    assert_eq!(audit.cross_client_cache_leaks, 0);
    assert_eq!(audit.broker_diagnostic_leaks, 0);
    assert_eq!(audit.total_leaks, 0);

    // Cross-space client in Space B MUST be denied sharing Space A's RO-VMO.
    broker.register_client(ClientId(99), space_b, domain_b);
    let cross_err = broker
        .acquire_lease(LeaseRequest {
            client_id: ClientId(99),
            client_space: space_b,
            client_domain: domain_b,
            resource_key: String::from("weights:space-a-shared"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 110,
        })
        .expect_err("cross-space sharing must be strictly denied");
    assert!(matches!(
        cross_err,
        ExchangeError::IncompatibleSpaceOrTrustDomain { .. }
    ));

    // Verify fail-closed fallback to IsolatedInstance whenever guarantees are unavailable:
    // (a) Single-process restricted license.
    let mut restricted_lic = base_reg(
        "weights:single-proc-license",
        1,
        ResourceKind::ModelWeights,
        space_a,
        8 * 1024 * 1024,
        8 * 1024 * 1024,
        b"RESTRICTED_LICENSE_BLOB",
    );
    restricted_lic.license = LicenseClass::SingleProcessRestricted;
    broker.register_resource(restricted_lic).unwrap();
    let lic_lease = broker
        .acquire_lease(LeaseRequest {
            client_id: ClientId(1),
            client_space: space_a,
            client_domain: domain_a,
            resource_key: String::from("weights:single-proc-license"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 115,
        })
        .unwrap();
    assert_eq!(lic_lease.mode, SharingMode::IsolatedInstance);
    assert_eq!(
        lic_lease.isolation_evidence,
        IsolationEvidenceKind::FullProcessIsolationFallback
    );
    assert_eq!(lic_lease.private_copy_bytes, 8 * 1024 * 1024);

    // (b) Confidential privacy policy -> IsolatedInstance.
    let mut confidential = base_reg(
        "weights:confidential-private",
        1,
        ResourceKind::ModelWeights,
        space_a,
        4 * 1024 * 1024,
        4 * 1024 * 1024,
        b"CONFIDENTIAL_BLOB",
    );
    confidential.privacy_policy = PrivacyPolicy::ConfidentialPrivate;
    broker.register_resource(confidential).unwrap();
    let priv_lease = broker
        .acquire_lease(LeaseRequest {
            client_id: ClientId(1),
            client_space: space_a,
            client_domain: domain_a,
            resource_key: String::from("weights:confidential-private"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 116,
        })
        .unwrap();
    assert_eq!(priv_lease.mode, SharingMode::IsolatedInstance);

    // (c) SharedService requested with immutable data evidence ONLY (no sandbox evidence!) ->
    // MUST NOT conflate immutable data evidence with shared-service isolation -> IsolatedInstance.
    let mut exec_no_sandbox = base_reg(
        "decoder:no-sandbox-evidence",
        1,
        ResourceKind::MultimediaDecoder,
        space_a,
        6 * 1024 * 1024,
        6 * 1024 * 1024,
        b"DECODER_BINARY_NO_SANDBOX",
    );
    exec_no_sandbox.backend = String::from("decoder-sandbox-v1");
    exec_no_sandbox.immutable_verified = true;
    exec_no_sandbox.shared_service_sandbox_verified = false;
    broker.register_resource(exec_no_sandbox).unwrap();
    let svc_fallback = broker
        .acquire_lease(LeaseRequest {
            client_id: ClientId(1),
            client_space: space_a,
            client_domain: domain_a,
            resource_key: String::from("decoder:no-sandbox-evidence"),
            requested_mode: SharingMode::SharedService,
            now_tick: 117,
        })
        .unwrap();
    assert_eq!(svc_fallback.mode, SharingMode::IsolatedInstance);
    assert_eq!(
        svc_fallback.isolation_evidence,
        IsolationEvidenceKind::FullProcessIsolationFallback
    );

    // (d) Unverified immutability -> IsolatedInstance.
    let mut unverified_dict = base_reg(
        "dict:unverified-ro",
        1,
        ResourceKind::Dictionary,
        space_a,
        2 * 1024 * 1024,
        2 * 1024 * 1024,
        b"UNVERIFIED_DICT",
    );
    unverified_dict.immutable_verified = false;
    broker.register_resource(unverified_dict).unwrap();
    let dict_fallback = broker
        .acquire_lease(LeaseRequest {
            client_id: ClientId(1),
            client_space: space_a,
            client_domain: domain_a,
            resource_key: String::from("dict:unverified-ro"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 118,
        })
        .unwrap();
    assert_eq!(dict_fallback.mode, SharingMode::IsolatedInstance);
}

#[test]
fn version_retirement_bounded_queue_backpressure_and_idle_eviction() {
    let mut cfg = BrokerConfig::strict_default();
    cfg.max_queue_len = 2;
    cfg.idle_ttl_ticks = 50;
    let mut broker = ResourceExchangeBroker::new(cfg);

    let space = SpaceId(3);
    let domain = TrustDomain::WorkspaceSpace(space);
    broker.register_client(ClientId(1), space, domain);
    broker.register_client(ClientId(2), space, domain);
    broker.register_client(ClientId(3), space, domain);

    let v1_id = broker
        .register_resource(base_reg(
            "dict:multilingual",
            1,
            ResourceKind::Dictionary,
            space,
            10 * 1024 * 1024,
            10 * 1024 * 1024,
            b"DICTIONARY_V1_PAYLOAD",
        ))
        .unwrap();

    // Client 1 binds v1.
    let lease_c1_v1 = broker
        .acquire_lease(LeaseRequest {
            client_id: ClientId(1),
            client_space: space,
            client_domain: domain,
            resource_key: String::from("dict:multilingual"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 10,
        })
        .unwrap();
    assert_eq!(lease_c1_v1.version, ResourceVersion(1));

    // Retire v1 -> v2 while Client 1 is still active on v1.
    let retire = broker
        .retire_version(base_reg(
            "dict:multilingual",
            2,
            ResourceKind::Dictionary,
            space,
            12 * 1024 * 1024,
            12 * 1024 * 1024,
            b"DICTIONARY_V2_PAYLOAD",
        ))
        .unwrap();
    assert_eq!(retire.retired_vmo_id, v1_id);
    assert_eq!(retire.retired_active_leases, 1);
    assert!(!retire.retired_reclaimed_immediately);
    assert_eq!(retire.new_version, ResourceVersion(2));
    assert_eq!(
        broker.get_vmo(v1_id).unwrap().lifecycle,
        RoVmoLifecycle::RetiredPinned
    );

    // Bounded queue backpressure: queue accepts 2 requests, rejects the 3rd cleanly.
    let req_c2 = LeaseRequest {
        client_id: ClientId(2),
        client_space: space,
        client_domain: domain,
        resource_key: String::from("dict:multilingual"),
        requested_mode: SharingMode::ReadOnlyMapping,
        now_tick: 20,
    };
    let req_c3 = LeaseRequest {
        client_id: ClientId(3),
        client_space: space,
        client_domain: domain,
        resource_key: String::from("dict:multilingual"),
        requested_mode: SharingMode::ReadOnlyMapping,
        now_tick: 25,
    };
    assert_eq!(broker.enqueue_request(req_c2.clone()).unwrap(), 1);
    assert_eq!(broker.enqueue_request(req_c3).unwrap(), 2);
    let full_err = broker
        .enqueue_request(req_c2)
        .expect_err("3rd queued request must hit bounded queue ceiling");
    assert_eq!(
        full_err,
        ExchangeError::BoundedQueueFull {
            capacity: 2,
            queued: 2
        }
    );

    // Drain queue -> new clients automatically bind v2 while Client 1 finishes cleanly on v1!
    let lease_c2_v2 = broker.process_next_queued().unwrap().unwrap();
    let lease_c3_v2 = broker.process_next_queued().unwrap().unwrap();
    assert_eq!(lease_c2_v2.version, ResourceVersion(2));
    assert_eq!(lease_c3_v2.version, ResourceVersion(2));

    let out_v1 = broker
        .execute_isolated_client_work(
            lease_c1_v1.lease_id,
            "c1-v1-prompt",
            b"kv1",
            b"buf1",
            "cred1",
            "diag1",
            30,
        )
        .unwrap();
    assert!(out_v1.contains("v1"));

    // Once Client 1 finishes and releases v1, the retired v1 RO-VMO is automatically reclaimed!
    let reclaimed = broker.release_lease(lease_c1_v1.lease_id).unwrap();
    assert_eq!(reclaimed, vec![v1_id]);
    assert!(broker.get_vmo(v1_id).is_none());

    // Idle eviction: touch Client 2 at tick 60, leave Client 3 idle since tick 25; evict at tick 80.
    broker.touch_lease(lease_c2_v2.lease_id, 60).unwrap();
    let eviction = broker.evict_idle_leases(80);
    assert_eq!(eviction.evicted_leases, vec![lease_c3_v2.lease_id]);
    assert_eq!(eviction.remaining_active_leases, 1);
    assert_eq!(
        broker.get_lease(lease_c3_v2.lease_id).unwrap().state,
        LeaseState::ExpiredIdle
    );
    assert!(broker.get_lease(lease_c2_v2.lease_id).unwrap().is_active());

    // Final release -> zero remaining references.
    broker.release_lease(lease_c2_v2.lease_id).unwrap();
    let cleanup = broker.verify_full_cleanup();
    assert!(cleanup.clean);
    assert_eq!(cleanup.active_refcount, 0);
    assert_eq!(cleanup.leaked_refs, 0);
}

#[test]
fn fault_recovery_handles_termination_revocation_broker_crash_and_full_cleanup() {
    let mut broker = ResourceExchangeBroker::new(BrokerConfig::strict_default());
    let space = SpaceId(4);
    let domain = TrustDomain::WorkspaceSpace(space);

    broker
        .register_resource(base_reg(
            "weights:resilience-test",
            1,
            ResourceKind::ModelWeights,
            space,
            24 * 1024 * 1024,
            20 * 1024 * 1024,
            b"RESILIENCE_RO_VMO_WEIGHTS_V1",
        ))
        .unwrap();

    let mut leases = Vec::new();
    for id in 1..=4u64 {
        let cid = ClientId(id);
        broker.register_client(cid, space, domain);
        let lease = broker
            .acquire_lease(LeaseRequest {
                client_id: cid,
                client_space: space,
                client_domain: domain,
                resource_key: String::from("weights:resilience-test"),
                requested_mode: SharingMode::ReadOnlyMapping,
                now_tick: 10,
            })
            .unwrap();
        broker
            .execute_isolated_client_work(
                lease.lease_id,
                &format!("prompt-{id}"),
                format!("kv-{id}").as_bytes(),
                format!("buf-{id}").as_bytes(),
                &format!("cred-{id}"),
                &format!("diag-{id}"),
                12,
            )
            .unwrap();
        leases.push(lease);
    }

    // 1. Terminate Client 1 -> drops lease, wipes private arena, unaffected clients keep running.
    let term = broker.terminate_client(ClientId(1)).unwrap();
    assert_eq!(term.dropped_leases, vec![leases[0].lease_id]);
    assert!(term.private_arena_wiped);
    assert!(matches!(
        broker.client_session(ClientId(1)),
        Err(ExchangeError::ClientNotFound(_))
    ));
    assert!(matches!(
        broker.execute_isolated_client_work(leases[0].lease_id, "after-term", b"", b"", "", "", 15),
        Err(ExchangeError::LeaseInactive {
            state: LeaseState::ClientTerminated,
            ..
        })
    ));

    // 2. Revoke single lease on Client 2 -> Client 2's lease fails, Clients 3 & 4 unaffected.
    broker.revoke_lease(leases[1].lease_id).unwrap();
    assert!(matches!(
        broker.execute_isolated_client_work(
            leases[1].lease_id,
            "after-revoke",
            b"",
            b"",
            "",
            "",
            16
        ),
        Err(ExchangeError::LeaseInactive {
            state: LeaseState::Revoked,
            ..
        })
    ));

    // Queue a transient request right before simulating a broker crash.
    broker
        .enqueue_request(LeaseRequest {
            client_id: ClientId(2),
            client_space: space,
            client_domain: domain,
            resource_key: String::from("weights:resilience-test"),
            requested_mode: SharingMode::ReadOnlyMapping,
            now_tick: 18,
        })
        .unwrap();

    // 3. Simulate broker crash & recovery -> unaffected clients 3 & 4 recover cleanly on epoch 2.
    let recovery = broker.simulate_broker_crash_and_recover().unwrap();
    assert_eq!(recovery.previous_epoch, 1);
    assert_eq!(recovery.recovered_epoch, 2);
    assert_eq!(recovery.dropped_queued_requests, 1);
    assert_eq!(recovery.revalidated_active_leases, 2);
    assert_eq!(recovery.unaffected_clients_recovered, 2);
    assert_eq!(broker.queued_request_count(), 0);

    // Unaffected clients 3 & 4 continue executing cleanly after broker restart.
    for lease in &leases[2..4] {
        let out = broker
            .execute_isolated_client_work(
                lease.lease_id,
                "post-recovery-prompt",
                b"post-kv",
                b"post-buf",
                "post-cred",
                "post-diag",
                25,
            )
            .expect("unaffected clients must recover cleanly after broker crash");
        assert!(out.contains("v1"));
    }

    // Revoked lease does NOT resurrect across broker recovery.
    assert_eq!(
        broker.get_lease(leases[1].lease_id).unwrap().state,
        LeaseState::Revoked
    );

    // Release surviving leases -> verify final cleanup releases ALL references cleanly.
    broker.release_lease(leases[2].lease_id).unwrap();
    broker.release_lease(leases[3].lease_id).unwrap();
    let cleanup = broker.verify_full_cleanup();
    assert!(cleanup.clean);
    assert_eq!(cleanup.active_refcount, 0);
    assert_eq!(cleanup.leaked_refs, 0);
    assert_eq!(cleanup.active_leases, 0);
    assert_eq!(cleanup.retired_objects_remaining, 0);
}

#[test]
fn resource_manager_evaluates_all_workload_classes_separately() {
    let mut broker = ResourceExchangeBroker::new(BrokerConfig::strict_default());
    let space = SpaceId(9);
    let domain = TrustDomain::WorkspaceSpace(space);
    for id in 1..=3u64 {
        broker.register_client(ClientId(id), space, domain);
    }

    let specs = [
        (
            "asset:font:mono",
            ResourceKind::Font,
            "font-atlas-ro",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            4 * 1024 * 1024,
        ),
        (
            "asset:dict:en-es",
            ResourceKind::Dictionary,
            "dict-mmap-ro",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            6 * 1024 * 1024,
        ),
        (
            "weights:base-q8",
            ResourceKind::ModelWeights,
            "cpu-ro-vmo",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            32 * 1024 * 1024,
        ),
        (
            "weights:translation-sv-es",
            ResourceKind::TranslationModel,
            "cpu-ro-vmo",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            24 * 1024 * 1024,
        ),
        (
            "weights:speech-asr",
            ResourceKind::SpeechModel,
            "cpu-ro-vmo",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            20 * 1024 * 1024,
        ),
        (
            "asset:render:shaders-ro",
            ResourceKind::RenderingAsset,
            "cpu-ro-vmo",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            10 * 1024 * 1024,
        ),
        (
            "service:decoder:av1",
            ResourceKind::MultimediaDecoder,
            "decoder-sandbox-v1",
            SharingMode::SharedService,
            IsolationEvidenceKind::ExecutableSharedServiceSandbox,
            false,
            true,
            14 * 1024 * 1024,
        ),
        (
            "cache:public:pkg-index",
            ResourceKind::PublicCache,
            "cpu-ro-vmo",
            SharingMode::ReadOnlyMapping,
            IsolationEvidenceKind::ImmutableReadOnlyDataMapping,
            true,
            false,
            8 * 1024 * 1024,
        ),
    ];

    let mut all_leases = Vec::new();
    for (key, kind, backend, mode, expected_evidence, imm_ok, sandbox_ok, size) in specs {
        broker
            .register_resource(ResourceRegistration {
                resource_key: String::from(key),
                version: ResourceVersion(1),
                kind,
                backend: String::from(backend),
                trust_domain: domain,
                owner_space: space,
                license: LicenseClass::OpenRedistributable,
                privacy_policy: PrivacyPolicy::SpaceScopedImmutable,
                immutable_verified: imm_ok,
                shared_service_sandbox_verified: sandbox_ok,
                logical_ram_bytes: size,
                storage_bytes: size,
                payload: format!("PAYLOAD::{key}").into_bytes(),
            })
            .unwrap();

        for cid in 1..=3u64 {
            let lease = broker
                .acquire_lease(LeaseRequest {
                    client_id: ClientId(cid),
                    client_space: space,
                    client_domain: domain,
                    resource_key: String::from(key),
                    requested_mode: mode,
                    now_tick: 50,
                })
                .unwrap();
            assert_eq!(lease.mode, mode);
            assert_eq!(lease.isolation_evidence, expected_evidence);
            all_leases.push(lease);
        }
    }

    let view = broker.resource_manager_view();
    assert_eq!(view.schema_version, RESOURCE_EXCHANGE_SCHEMA_V1);
    assert_eq!(view.workloads.len(), ResourceKind::ALL.len());
    assert_eq!(view.active_lease_count, 24);
    assert_eq!(view.active_refcount, 24);
    assert!(view.shared_ram_bytes > 0);
    assert!(view.private_ram_bytes > 0);
    assert!(view.unique_storage_bytes > 0);
    assert!(view.overhead_bytes > 0);
    assert!(view.saved_ram_bytes > 0);

    // Explicitly verify TranslationModel, SpeechModel, RenderingAsset, MultimediaDecoder, and PublicCache.
    for required_kind in [
        ResourceKind::TranslationModel,
        ResourceKind::SpeechModel,
        ResourceKind::RenderingAsset,
        ResourceKind::MultimediaDecoder,
        ResourceKind::PublicCache,
    ] {
        let entry = view
            .workloads
            .iter()
            .find(|w| w.kind == required_kind)
            .expect("each workload class must be evaluated separately");
        assert_eq!(entry.active_objects, 1);
        assert_eq!(entry.active_clients, 3);
        assert!(entry.shared_ram_bytes > 0);
        assert!(entry.saved_ram_bytes > 0);
        if required_kind == ResourceKind::MultimediaDecoder {
            assert_eq!(entry.dominant_mode, Some(SharingMode::SharedService));
            assert_eq!(
                entry.isolation_evidence,
                Some(IsolationEvidenceKind::ExecutableSharedServiceSandbox)
            );
        } else {
            assert_eq!(entry.dominant_mode, Some(SharingMode::ReadOnlyMapping));
            assert_eq!(
                entry.isolation_evidence,
                Some(IsolationEvidenceKind::ImmutableReadOnlyDataMapping)
            );
        }
    }

    for lease in all_leases {
        broker.release_lease(lease.lease_id).unwrap();
    }
    assert!(broker.verify_full_cleanup().clean);
}
