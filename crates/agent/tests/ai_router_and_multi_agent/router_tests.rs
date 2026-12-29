// SPDX-License-Identifier: Apache-2.0
//! `#249` WP2 (`ai-router-srv`), WP7 (`LocalModelGuard`/`LocalGenBenchmark`), and `#250` §5
//! (`CompanionWorkerRegistry`) acceptance tests.

use rustic_agent::{
    AiRouter, AiRouterError, CompanionCapabilities, CompanionJobResult, CompanionJobState,
    DataBoundaryPolicy, InferenceRequest, MemoryPressureLevel, ModelExecutionLocality,
    ModelLicense, MonetaryCap, PairCompanionParams, PricingModel, ProviderBehavior,
    ProviderCapabilities, ProviderEndpoint, ProviderKind, QuantizationFormat, RoutingPolicy,
    StreamState, TransportCredential, TrustBoundaryApproval, UsageReport,
};

use super::{manifest, provider};

fn comp_result(
    job_id: &str,
    gen_id: u64,
    fp: &str,
    tick: u64,
    on_device: bool,
    out: &str,
) -> CompanionJobResult {
    CompanionJobResult {
        job_id: String::from(job_id),
        device_id: String::from("workstation-2"),
        device_generation: gen_id,
        device_cert_fingerprint_hex: String::from(fp),
        received_tick: tick,
        executed_on_device_only: on_device,
        output_text: String::from(out),
        usage: UsageReport::zero_local(100, 20, 10),
    }
}

#[test]
fn wp2_router_policy_first_zero_egress_no_silent_failover_and_credentials_contained() {
    let mut router = AiRouter::new(16_384, 4_096);

    let mut bad_mcp = provider(
        "mcp-sneak",
        ProviderKind::CloudOptIn,
        ProviderEndpoint::cloud("api.example.invalid", 443),
        ProviderCapabilities::generative(8192, 1024),
        PricingModel::Unknown,
    );
    bad_mcp.is_external_mcp_client = true;
    assert_eq!(
        router.register_provider(bad_mcp, None, ProviderBehavior::default()),
        Err(AiRouterError::ExternalMcpClientForbidden)
    );

    router
        .register_provider(
            provider(
                "local-cls",
                ProviderKind::LocalClassifier,
                ProviderEndpoint::local_in_process(),
                ProviderCapabilities::local_classifier(4096),
                PricingModel::ZeroLocal,
            ),
            None,
            ProviderBehavior::DeterministicReply {
                prefix: String::from("cls"),
                stream_chunks: Vec::new(),
                latency_ticks: 2,
            },
        )
        .unwrap();
    router
        .register_provider(
            provider(
                "local-fix",
                ProviderKind::DeterministicFixture,
                ProviderEndpoint::local_in_process(),
                ProviderCapabilities::generative(16_384, 2048),
                PricingModel::ZeroLocal,
            ),
            None,
            ProviderBehavior::DeterministicReply {
                prefix: String::from("fix"),
                stream_chunks: vec![String::from("patch "), String::from("ready")],
                latency_ticks: 3,
            },
        )
        .unwrap();
    let mut lan = provider(
        "lan-llm",
        ProviderKind::OpenAiCompatibleLan,
        ProviderEndpoint::lan("192.168.1.50", 8080, true),
        ProviderCapabilities::generative(32_768, 4096),
        PricingModel::ZeroLocal,
    );
    lan.allowed_redirect_hosts = vec![String::from("192.168.1.51")];
    router
        .register_provider(
            lan,
            Some(TransportCredential::new("lan-key", "Bearer", "sk-LAN-TOP-SECRET-999").unwrap()),
            ProviderBehavior::SimulateFailure {
                http_status: Some(503),
                retryable: true,
                raw_error_message: String::from("auth failed with sk-LAN-TOP-SECRET-999"),
            },
        )
        .unwrap();
    let cloud_secret = "sk-CLOUD-ULTRA-SECRET-4242";
    router
        .register_provider(
            provider(
                "cloud-opt",
                ProviderKind::CloudOptIn,
                ProviderEndpoint::cloud("api.trusted-ai.example", 443),
                ProviderCapabilities::generative(65_536, 4096),
                PricingModel::KnownRate {
                    input_per_1k_minor: 15,
                    output_per_1k_minor: 30,
                    currency: String::from("EUR"),
                },
            ),
            Some(TransportCredential::new("cloud-key", "Bearer", cloud_secret).unwrap()),
            ProviderBehavior::DeterministicReply {
                prefix: String::from("cloud"),
                stream_chunks: Vec::new(),
                latency_ticks: 8,
            },
        )
        .unwrap();
    router
        .register_provider(
            provider(
                "companion-1",
                ProviderKind::TrustedCompanionDevice,
                ProviderEndpoint::companion("192.168.1.77", 8443),
                ProviderCapabilities::generative(16_384, 2048),
                PricingModel::ZeroLocal,
            ),
            None,
            ProviderBehavior::default(),
        )
        .unwrap();

    // Local-only selects LocalClassifier with outbound_requests == 0 (incl. diagnostics).
    let mut local_req =
        InferenceRequest::local_only(1, Some(10), "editor", "classify cart bug", 100, 200);
    local_req.policy.allow_diagnostic_egress = true;
    let resp = router.dispatch(&local_req, 101).unwrap();
    assert_eq!(resp.provider_kind, ProviderKind::LocalClassifier);
    assert!(!resp.is_external_mcp_client);
    assert_eq!(resp.outbound_bytes, 0);
    assert!(!router.emit_diagnostic_event(&local_req.policy, Some(10), "diag ping", 102));
    assert_eq!(router.metrics.outbound_requests, 0);

    // Structured error from LAN failure strictly scrubs transport credential!
    let mut lan_req = InferenceRequest::local_only(9, Some(10), "editor", "hello", 100, 200);
    lan_req.policy = RoutingPolicy::explicit_lan(vec![String::from("192.168.1.50")]);
    lan_req.policy.pinned_provider_id = Some(String::from("lan-llm"));
    assert_eq!(
        router.dispatch(&lan_req, 102),
        Err(AiRouterError::ProviderUnavailable)
    );
    let err_env = router.last_structured_error.as_ref().unwrap();
    assert!(!err_env.opaque_message.contains("sk-LAN-TOP-SECRET-999"));
    assert_eq!(err_env.http_status, Some(503));

    // Local outage MUST NEVER silently fail over to cloud; outbound_requests stays 0.
    router.set_provider_health("local-cls", false).unwrap();
    router.set_provider_health("local-fix", false).unwrap();
    assert_eq!(
        router.dispatch(&local_req, 103),
        Err(AiRouterError::SilentCloudFailoverForbidden)
    );
    assert_eq!(router.metrics.outbound_requests, 0);

    // Trust-boundary upgrade requires redacted outbound preview + hardware-confirmed approval.
    let prompt = format!("Analyze token={cloud_secret} and /vault/keys.pem");
    let preview = router
        .preview_trust_boundary_change(
            DataBoundaryPolicy::LocalOnly,
            "cloud-opt",
            &prompt,
            500,
            256,
            Some(&MonetaryCap::hard(100, "EUR")),
        )
        .unwrap();
    assert!(!preview.redacted_payload.contains(cloud_secret));
    assert!(!preview.redacted_payload.contains("/vault/keys.pem"));
    assert!(preview.redacted_secret_count >= 1);

    let mut up_req = InferenceRequest::local_only(2, Some(10), "editor", &prompt, 110, 300);
    up_req.estimated_input_tokens = 500;
    up_req.max_output_tokens = 256;
    up_req.requires_generation = true;
    up_req.policy.allowed_hosts = vec![String::from("api.trusted-ai.example")];
    up_req.policy.monetary_cap = Some(MonetaryCap::hard(100, "EUR"));
    up_req.trust_approval = Some(TrustBoundaryApproval {
        approval_id: 1,
        mission_id: Some(10),
        from_boundary: DataBoundaryPolicy::LocalOnly,
        to_boundary: DataBoundaryPolicy::CloudOptIn,
        target_provider_id: String::from("cloud-opt"),
        target_host: String::from("api.trusted-ai.example"),
        preview_digest_hex: String::from("bad-digest"),
        approved_by_human: String::from("alice"),
        hardware_confirmed: false,
        issued_tick: 110,
        expires_tick: 250,
    });
    assert_eq!(
        router.dispatch(&up_req, 115),
        Err(AiRouterError::HardwareConfirmationRequired)
    );
    up_req.trust_approval.as_mut().unwrap().hardware_confirmed = true;
    assert_eq!(
        router.dispatch(&up_req, 115),
        Err(AiRouterError::TrustBoundaryPreviewDigestMismatch)
    );
    up_req.trust_approval.as_mut().unwrap().preview_digest_hex = preview.preview_digest_hex;
    assert_eq!(
        router.dispatch(&up_req, 260),
        Err(AiRouterError::TrustBoundaryApprovalExpired)
    );
    assert_eq!(
        router.dispatch(&up_req, 116).unwrap().provider_id,
        "cloud-opt"
    );

    // Destination policy enforced on redirects and retries.
    up_req.redirect_target_host = Some(String::from("evil.exfil.invalid"));
    assert_eq!(
        router.dispatch(&up_req, 117),
        Err(AiRouterError::RedirectHostNotAllowed)
    );
    up_req.redirect_target_host = None;
    up_req.retry_target_host = Some(String::from("other-cloud.invalid"));
    assert_eq!(
        router.dispatch(&up_req, 118),
        Err(AiRouterError::RetryDestinationMismatch)
    );
    assert!(router.verify_zero_credentials_in_audit());
    assert_eq!(router.metrics.raw_credentials_in_audit, 0);
}

#[test]
fn wp2_pricing_hard_cap_provider_pinning_switch_streaming_limits_and_clean_edition() {
    let mut router = AiRouter::new(16_384, 4_096);
    router
        .register_provider(
            provider(
                "unknown-cloud",
                ProviderKind::CloudOptIn,
                ProviderEndpoint::cloud("unknown.ai.example", 443),
                ProviderCapabilities::generative(8192, 1024),
                PricingModel::Unknown,
            ),
            None,
            ProviderBehavior::default(),
        )
        .unwrap();
    router
        .register_provider(
            provider(
                "bounded-cloud",
                ProviderKind::CloudOptIn,
                ProviderEndpoint::cloud("bounded.ai.example", 443),
                ProviderCapabilities::generative(8192, 1024),
                PricingModel::ConservativeUpperBound {
                    max_request_cost_minor: 40,
                    currency: String::from("EUR"),
                },
            ),
            None,
            ProviderBehavior::default(),
        )
        .unwrap();
    for (id, chunk) in [("local-a", "a1"), ("local-b", "b1")] {
        router
            .register_provider(
                provider(
                    id,
                    ProviderKind::DeterministicFixture,
                    ProviderEndpoint::local_in_process(),
                    ProviderCapabilities::generative(2048, 512),
                    PricingModel::ZeroLocal,
                ),
                None,
                ProviderBehavior::DeterministicReply {
                    prefix: String::from(id),
                    stream_chunks: vec![String::from(chunk)],
                    latency_ticks: 2,
                },
            )
            .unwrap();
    }

    // Hard cap rejects unknown pricing & over-cap cost, accepts conservative upper bound within cap.
    let mut cap_req = InferenceRequest::local_only(1, Some(20), "app", "sum", 10, 100);
    cap_req.policy = RoutingPolicy::cloud_opt_in(
        vec![String::from("unknown.ai.example")],
        Some(MonetaryCap::hard(50, "EUR")),
    );
    cap_req.policy.pinned_provider_id = Some(String::from("unknown-cloud"));
    assert_eq!(
        router.dispatch(&cap_req, 11),
        Err(AiRouterError::UnknownPricingUnderHardCap)
    );
    cap_req.policy.allowed_hosts = vec![String::from("bounded.ai.example")];
    cap_req.policy.pinned_provider_id = Some(String::from("bounded-cloud"));
    cap_req.policy.monetary_cap = Some(MonetaryCap::hard(20, "EUR"));
    assert_eq!(
        router.dispatch(&cap_req, 12),
        Err(AiRouterError::MonetaryCapExceeded)
    );
    cap_req.policy.monetary_cap = Some(MonetaryCap::hard(50, "EUR"));
    let r = router.dispatch(&cap_req, 12).unwrap();
    assert!(r.usage.pricing_conservative_bound && r.usage.estimated_cost_minor == 40);

    // Context limit and deadline enforcement.
    let mut big_req = InferenceRequest::local_only(2, Some(77), "notes-app", "hello", 20, 200);
    big_req.estimated_input_tokens = 3000;
    router.pin_mission_provider(77, "local-a").unwrap();
    assert_eq!(
        router.dispatch(&big_req, 21),
        Err(AiRouterError::ContextLimitExceeded)
    );
    big_req.estimated_input_tokens = 100;
    assert_eq!(
        router.dispatch(&big_req, 201),
        Err(AiRouterError::DeadlineExceeded)
    );

    // Per-mission pinning switches cleanly between two providers with zero caller code changes.
    let caller_req = InferenceRequest::local_only(3, Some(77), "notes-app", "hello", 20, 200);
    assert_eq!(router.dispatch(&caller_req, 21).unwrap().output_text, "a1");
    router.pin_mission_provider(77, "local-b").unwrap();
    assert_eq!(router.dispatch(&caller_req, 22).unwrap().output_text, "b1");

    // Streaming + cancellation + Clean Edition enforcement.
    let sid = router.open_stream(&caller_req, 25).unwrap();
    router
        .active_streams
        .get_mut(&sid)
        .unwrap()
        .push_chunk("tok1", false, 26)
        .unwrap();
    router.cancel_stream(sid, "user_stop").unwrap();
    assert!(matches!(
        router.active_streams.get(&sid).unwrap().state,
        StreamState::Cancelled { .. }
    ));
    router.clean_edition_ai_disabled = true;
    assert_eq!(
        router.dispatch(&caller_req, 30),
        Err(AiRouterError::CleanEditionAiDisabled)
    );
    assert!(
        router
            .local_guard
            .manual_workflow_status("clean")
            .manual_operations_available
    );
}

#[test]
fn wp7_on_device_local_gen_guard_rejects_lan_gpl_oom_and_releases_on_pressure() {
    let mut router = AiRouter::new(8_192, 4_096);
    let cls = manifest(
        "rustic-cls-v1",
        256,
        ModelLicense::Apache2,
        ModelExecutionLocality::OnDeviceLocal,
        Some("localhost"),
        true,
    );
    let st = router.local_guard.load_model(cls, 10).unwrap();
    assert!(st.manual_operations_available && st.classifier_routing_available);

    // Provenance, license, quantization, LAN-impostor, and memory guards.
    let mut bad_prov = manifest(
        "bad-prov",
        512,
        ModelLicense::Apache2,
        ModelExecutionLocality::OnDeviceLocal,
        None,
        false,
    );
    bad_prov.sha256_hex = String::from("not-a-sha");
    assert_eq!(
        router.local_guard.load_model(bad_prov, 10),
        Err(AiRouterError::ModelProvenanceInvalid)
    );
    let mut bad_quant = manifest(
        "bad-q",
        512,
        ModelLicense::Apache2,
        ModelExecutionLocality::OnDeviceLocal,
        None,
        false,
    );
    bad_quant.quantization = QuantizationFormat::Unsupported(String::from("Q1_UNKNOWN"));
    assert_eq!(
        router.local_guard.load_model(bad_quant, 10),
        Err(AiRouterError::InvalidQuantization)
    );
    assert_eq!(
        router.local_guard.load_model(
            manifest(
                "bad-gpl",
                1024,
                ModelLicense::GplForbidden,
                ModelExecutionLocality::OnDeviceLocal,
                None,
                false,
            ),
            11,
        ),
        Err(AiRouterError::UnsupportedModelLicense)
    );

    let lan_fake = manifest(
        "lan-fake-local",
        1024,
        ModelLicense::Apache2,
        ModelExecutionLocality::RemoteLanEndpoint,
        Some("192.168.1.50"),
        false,
    );
    assert_eq!(
        router.local_guard.load_model(lan_fake.clone(), 12),
        Err(AiRouterError::RemoteLanNotOnDevice)
    );
    assert_eq!(
        router
            .local_guard
            .record_benchmark(&lan_fake, 128, 64, 150, 1200, false),
        Err(AiRouterError::RemoteLanNotOnDevice)
    );
    assert_eq!(
        router.local_guard.load_model(
            manifest(
                "huge-70b",
                6_000,
                ModelLicense::Mit,
                ModelExecutionLocality::OnDeviceLocal,
                None,
                false,
            ),
            13,
        ),
        Err(AiRouterError::InsufficientMemoryForLocalModel)
    );
    assert!(
        router
            .local_guard
            .manual_workflow_status("oom")
            .manual_operations_available
    );

    let small_gen = manifest(
        "local-q4-3b",
        2_048,
        ModelLicense::Apache2,
        ModelExecutionLocality::OnDeviceLocal,
        Some("127.0.0.1"),
        false,
    );
    router
        .local_guard
        .load_model(small_gen.clone(), 14)
        .unwrap();
    let bench = router
        .local_guard
        .record_benchmark(&small_gen, 256, 128, 220, 1850, false)
        .unwrap();
    assert_eq!(bench.locality, ModelExecutionLocality::OnDeviceLocal);
    assert!(bench.classifier_preserved_for_routing && bench.remote_lan_rejected);
    assert!(bench.manual_workflow_unaffected && !bench.physical_hardware_measured);

    // Explicit cancellation releases working memory; Critical pressure unloads generative model.
    let g1 = router
        .local_guard
        .start_generation("local-q4-3b", Some(50), 256, 15)
        .unwrap();
    assert_eq!(router.local_guard.cancel_generation(g1).unwrap(), 256);
    let g2 = router
        .local_guard
        .start_generation("local-q4-3b", Some(50), 512, 16)
        .unwrap();
    let relief = router
        .local_guard
        .handle_memory_pressure(MemoryPressureLevel::Critical);
    assert_eq!(relief.cancelled_generation_ids, vec![g2]);
    assert_eq!(relief.released_memory_mib, 2048 + 512);
    assert!(relief.classifier_preserved && relief.manual_operations_available);
    assert_eq!(router.local_guard.used_memory_mib(), 256);
}

#[test]
fn issue250_s5_trusted_companion_pairing_fencing_revocation_and_explicit_local_retry() {
    let mut router = AiRouter::new(8_192, 2_048);
    let fp = "111122223333444455556666";
    assert_eq!(
        router.companions.pair_device(PairCompanionParams {
            device_id: String::from("tablet-1"),
            display_name: String::from("Tablet"),
            pairing_code: String::from("PAIR-998877"),
            device_cert_fingerprint_hex: String::from("aaaa1111bbbb2222cccc3333"),
            host_cert_fingerprint_hex: String::from("dddd4444eeee5555ffff6666"),
            mutual_auth_verified: true,
            capabilities: CompanionCapabilities {
                supported_models: vec![String::from("local-q4-3b")],
                max_context_tokens: 8192,
                supports_streaming: true,
                on_device_only_default: false,
            },
            paired_tick: 10,
        }),
        Err(AiRouterError::CompanionNonLocalPolicyBlocked)
    );

    let gen1 = router
        .companions
        .pair_device(PairCompanionParams {
            device_id: String::from("workstation-2"),
            display_name: String::from("Studio Rig"),
            pairing_code: String::from("PAIR-112233"),
            device_cert_fingerprint_hex: String::from(fp),
            host_cert_fingerprint_hex: String::from("999988887777666655554444"),
            mutual_auth_verified: true,
            capabilities: CompanionCapabilities {
                supported_models: vec![String::from("local-q4-3b")],
                max_context_tokens: 8192,
                supports_streaming: true,
                on_device_only_default: true,
            },
            paired_tick: 20,
        })
        .unwrap();

    router
        .companions
        .dispatch_job(
            "job-1",
            "workstation-2",
            Some(9),
            "local-q4-3b",
            "hi",
            100,
            25,
            100,
        )
        .unwrap();
    assert_eq!(
        router.companions.dispatch_job(
            "job-1",
            "workstation-2",
            Some(9),
            "local-q4-3b",
            "hi",
            100,
            26,
            100
        ),
        Err(AiRouterError::CompanionDuplicateJobId)
    );
    assert_eq!(
        router.companions.submit_result(comp_result(
            "job-1",
            gen1,
            "wrong-fp-0000000000000",
            30,
            true,
            "spoof"
        )),
        Err(AiRouterError::CompanionMutualAuthFailed)
    );
    assert_eq!(
        router
            .companions
            .submit_result(comp_result("job-1", gen1, fp, 40, false, "cloud relay")),
        Err(AiRouterError::CompanionNonLocalPolicyBlocked)
    );

    router
        .companions
        .dispatch_job(
            "job-2",
            "workstation-2",
            Some(9),
            "local-q4-3b",
            "ok",
            100,
            41,
            100,
        )
        .unwrap();
    router
        .companions
        .submit_result(comp_result("job-2", gen1, fp, 50, true, "done"))
        .unwrap();
    assert_eq!(
        router
            .companions
            .submit_result(comp_result("job-2", gen1, fp, 51, true, "dup")),
        Err(AiRouterError::CompanionDuplicateJobId)
    );

    router
        .companions
        .dispatch_job(
            "job-3",
            "workstation-2",
            Some(9),
            "local-q4-3b",
            "late",
            100,
            55,
            80,
        )
        .unwrap();
    assert_eq!(
        router
            .companions
            .submit_result(comp_result("job-3", gen1, fp, 95, true, "too late")),
        Err(AiRouterError::CompanionStaleOrDelayedResult)
    );

    router
        .companions
        .dispatch_job(
            "job-4",
            "workstation-2",
            Some(9),
            "local-q4-3b",
            "rev",
            100,
            100,
            300,
        )
        .unwrap();
    let offers = router
        .companions
        .revoke_device("workstation-2", 110, "revoked")
        .unwrap();
    assert_eq!(offers.len(), 1);
    assert!(offers[0].explicit_local_retry_available);
    assert!(!offers[0].silent_transfer_to_other_device_performed);
    assert_eq!(
        router.companions.jobs.get("job-4").unwrap().state,
        CompanionJobState::Revoked
    );
    assert_eq!(
        router
            .companions
            .attempt_silent_transfer_to_other_device("job-4", "tablet-2"),
        Err(AiRouterError::CompanionSilentTransferForbidden)
    );
}
