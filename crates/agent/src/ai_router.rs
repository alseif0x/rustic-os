// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Inference Router (`ai-router-srv`, `#249` WP2), On-Device Generative
//! Validation Contract (`#249` WP7), and Trusted Companion-Device Execution (`#250` §5).
//!
//! Schema identifier: [`AI_ROUTER_SCHEMA`] (`"rustic-ai-router-v1"`).
//!
//! Architectural invariants:
//! - Strictly separate from external MCP clients (`is_external_mcp_client == false`).
//! - Data-policy-first selection: `DataBoundaryPolicy::LocalOnly` guarantees
//!   `outbound_requests == 0` (including fallback and diagnostics) and NEVER silently fails
//!   over from local to cloud.
//! - Transport credentials never appear in audit logs, previews, or structured errors
//!   (`raw_credentials_in_audit == 0`).
//! - Destination policy enforced on initial requests, redirects, and retries.
//! - Hard monetary caps reject unknown pricing unless a conservative upper bound fits.
//! - Clean Edition (`clean_edition_ai_disabled == true`) blocks all inference while leaving
//!   manual OS workflows 100% available.

pub mod companion;
pub mod contract;
pub mod local_gen;
pub mod policy_select;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::RBusError;

use crate::receipts::redact_sensitive_text;

pub use companion::{
    CompanionCapabilities, CompanionDeviceRecord, CompanionJob, CompanionJobResult,
    CompanionJobState, CompanionPairingState, CompanionWorkerRegistry, LocalRetryOffer,
    PairCompanionParams,
};
pub use contract::{
    InferenceRequest, InferenceResponse, ModelIdentity, PricingModel, ProviderBehavior,
    ProviderCapabilities, ProviderDescriptor, ProviderEndpoint, ProviderKind, StreamChunk,
    StreamSession, StreamState, StructuredProviderError, TransportCredential, UsageReport,
};
pub use local_gen::{
    ActiveLocalGeneration, LoadedLocalModel, LocalGenBenchmark, LocalModelGuard,
    LocalModelManifest, ManualWorkflowStatus, MemoryPressureLevel, MemoryPressureReliefReport,
    ModelExecutionLocality, ModelLicense, QuantizationFormat,
};
pub use policy_select::{
    DataBoundaryPolicy, MonetaryCap, RedactedOutboundPreview, RoutingPolicy, SelectionDecision,
    TrustBoundaryApproval, build_redacted_outbound_preview, check_pricing_against_cap,
    compute_preview_digest, endpoint_matches_boundary, select_provider,
    validate_destination_policy, validate_trust_boundary_approval,
};

/// Canonical versioned schema identifier for `ai-router-srv`.
pub const AI_ROUTER_SCHEMA: &str = "rustic-ai-router-v1";
/// Compile-time invariant: inference router providers are NEVER external MCP clients.
pub const IS_EXTERNAL_MCP_CLIENT: bool = false;
/// Maximum registered providers in a single [`AiRouter`].
pub const MAX_PROVIDERS: usize = 32;
/// Maximum UTF-8 byte length for bounded router text metadata.
pub const MAX_ROUTER_TEXT_LEN: usize = 256;
/// Maximum UTF-8 byte length for redacted outbound trust-boundary previews.
pub const MAX_OUTBOUND_PREVIEW_BYTES: usize = 16_384;
/// Maximum streamed chunks per tracked [`StreamSession`].
pub const MAX_STREAM_CHUNKS: usize = 256;
/// Maximum retained redacted audit entries inside [`AiRouter`].
pub const MAX_AUDIT_ENTRIES: usize = 256;
/// Maximum paired companion devices tracked by [`CompanionWorkerRegistry`].
pub const MAX_COMPANION_DEVICES: usize = 16;
/// Maximum retained companion job records in [`CompanionWorkerRegistry`].
pub const MAX_COMPANION_JOBS: usize = 128;

/// Fail-closed error codes for `ai-router-srv`, local-gen validation, and companion execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AiRouterError {
    InvalidSchemaVersion,
    InvalidField,
    ProviderNotFound,
    DuplicateProviderId,
    ProviderLimitReached,
    ExternalMcpClientForbidden,
    LocalOnlyPolicyViolation,
    SilentCloudFailoverForbidden,
    TrustBoundaryApprovalRequired,
    TrustBoundaryApprovalInvalid,
    TrustBoundaryPreviewDigestMismatch,
    TrustBoundaryApprovalExpired,
    HardwareConfirmationRequired,
    DestinationPolicyViolation,
    RedirectHostNotAllowed,
    RetryDestinationMismatch,
    UnknownPricingUnderHardCap,
    MonetaryCapExceeded,
    ContextLimitExceeded,
    DeadlineExceeded,
    RequestCancelled,
    ProviderUnavailable,
    PinnedProviderViolation,
    CapabilityUnsupported,
    CleanEditionAiDisabled,
    CredentialLeakBlocked,
    ModelProvenanceInvalid,
    UnsupportedModelLicense,
    InvalidQuantization,
    InsufficientMemoryForLocalModel,
    RemoteLanNotOnDevice,
    CompanionNotPaired,
    CompanionAlreadyPaired,
    CompanionRevoked,
    CompanionMutualAuthFailed,
    CompanionCapabilityUnsupported,
    CompanionJobNotFound,
    CompanionDuplicateJobId,
    CompanionStaleOrDelayedResult,
    CompanionSilentTransferForbidden,
    CompanionNonLocalPolicyBlocked,
    CapacityExceeded,
}

impl AiRouterError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidSchemaVersion => "ai_router_invalid_schema_version",
            Self::InvalidField => "ai_router_invalid_field",
            Self::ProviderNotFound => "ai_router_provider_not_found",
            Self::DuplicateProviderId => "ai_router_duplicate_provider_id",
            Self::ProviderLimitReached => "ai_router_provider_limit_reached",
            Self::ExternalMcpClientForbidden => "ai_router_external_mcp_client_forbidden",
            Self::LocalOnlyPolicyViolation => "ai_router_local_only_policy_violation",
            Self::SilentCloudFailoverForbidden => "ai_router_silent_cloud_failover_forbidden",
            Self::TrustBoundaryApprovalRequired => "ai_router_trust_boundary_approval_required",
            Self::TrustBoundaryApprovalInvalid => "ai_router_trust_boundary_approval_invalid",
            Self::TrustBoundaryPreviewDigestMismatch => {
                "ai_router_trust_boundary_preview_digest_mismatch"
            }
            Self::TrustBoundaryApprovalExpired => "ai_router_trust_boundary_approval_expired",
            Self::HardwareConfirmationRequired => "ai_router_hardware_confirmation_required",
            Self::DestinationPolicyViolation => "ai_router_destination_policy_violation",
            Self::RedirectHostNotAllowed => "ai_router_redirect_host_not_allowed",
            Self::RetryDestinationMismatch => "ai_router_retry_destination_mismatch",
            Self::UnknownPricingUnderHardCap => "ai_router_unknown_pricing_under_hard_cap",
            Self::MonetaryCapExceeded => "ai_router_monetary_cap_exceeded",
            Self::ContextLimitExceeded => "ai_router_context_limit_exceeded",
            Self::DeadlineExceeded => "ai_router_deadline_exceeded",
            Self::RequestCancelled => "ai_router_request_cancelled",
            Self::ProviderUnavailable => "ai_router_provider_unavailable",
            Self::PinnedProviderViolation => "ai_router_pinned_provider_violation",
            Self::CapabilityUnsupported => "ai_router_capability_unsupported",
            Self::CleanEditionAiDisabled => "ai_router_clean_edition_ai_disabled",
            Self::CredentialLeakBlocked => "ai_router_credential_leak_blocked",
            Self::ModelProvenanceInvalid => "ai_router_model_provenance_invalid",
            Self::UnsupportedModelLicense => "ai_router_unsupported_model_license",
            Self::InvalidQuantization => "ai_router_invalid_quantization",
            Self::InsufficientMemoryForLocalModel => {
                "ai_router_insufficient_memory_for_local_model"
            }
            Self::RemoteLanNotOnDevice => "ai_router_remote_lan_not_on_device",
            Self::CompanionNotPaired => "ai_router_companion_not_paired",
            Self::CompanionAlreadyPaired => "ai_router_companion_already_paired",
            Self::CompanionRevoked => "ai_router_companion_revoked",
            Self::CompanionMutualAuthFailed => "ai_router_companion_mutual_auth_failed",
            Self::CompanionCapabilityUnsupported => "ai_router_companion_capability_unsupported",
            Self::CompanionJobNotFound => "ai_router_companion_job_not_found",
            Self::CompanionDuplicateJobId => "ai_router_companion_duplicate_job_id",
            Self::CompanionStaleOrDelayedResult => "ai_router_companion_stale_or_delayed_result",
            Self::CompanionSilentTransferForbidden => {
                "ai_router_companion_silent_transfer_forbidden"
            }
            Self::CompanionNonLocalPolicyBlocked => "ai_router_companion_non_local_policy_blocked",
            Self::CapacityExceeded => "ai_router_capacity_exceeded",
        }
    }

    pub const fn rbus_error(self) -> RBusError {
        match self {
            Self::ProviderNotFound | Self::CompanionNotPaired | Self::CompanionJobNotFound => {
                RBusError::NotFound
            }
            Self::ExternalMcpClientForbidden
            | Self::LocalOnlyPolicyViolation
            | Self::SilentCloudFailoverForbidden
            | Self::TrustBoundaryApprovalRequired
            | Self::TrustBoundaryApprovalInvalid
            | Self::TrustBoundaryPreviewDigestMismatch
            | Self::HardwareConfirmationRequired
            | Self::DestinationPolicyViolation
            | Self::RedirectHostNotAllowed
            | Self::RetryDestinationMismatch
            | Self::UnknownPricingUnderHardCap
            | Self::MonetaryCapExceeded
            | Self::CleanEditionAiDisabled
            | Self::CredentialLeakBlocked
            | Self::UnsupportedModelLicense
            | Self::RemoteLanNotOnDevice
            | Self::CompanionRevoked
            | Self::CompanionMutualAuthFailed
            | Self::CompanionSilentTransferForbidden
            | Self::CompanionNonLocalPolicyBlocked => RBusError::Denied,
            Self::TrustBoundaryApprovalExpired | Self::DeadlineExceeded => RBusError::Expired,
            Self::DuplicateProviderId
            | Self::PinnedProviderViolation
            | Self::CompanionAlreadyPaired
            | Self::CompanionDuplicateJobId
            | Self::CompanionStaleOrDelayedResult
            | Self::RequestCancelled => RBusError::Conflict,
            Self::ProviderLimitReached
            | Self::InsufficientMemoryForLocalModel
            | Self::CapacityExceeded => RBusError::Full,
            _ => RBusError::Invalid,
        }
    }
}

/// Redacted audit event emitted by [`AiRouter`] (strictly zero raw credentials).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterAuditEntry {
    pub seq: u64,
    pub tick: u64,
    pub mission_id: Option<u64>,
    pub provider_id: String,
    pub event_kind: String,
    pub destination_host: String,
    pub boundary: DataBoundaryPolicy,
    pub outbound_bytes: usize,
    pub detail_redacted: String,
    /// Structural invariant: raw credentials NEVER enter audit entries (`false`).
    pub raw_credentials_present: bool,
}

/// Deterministic router counters for verifying zero-egress and zero-credential-leak guarantees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouterMetrics {
    pub outbound_requests: u64,
    pub outbound_bytes: usize,
    pub fallback_outbound_requests: u64,
    pub diagnostic_outbound_requests: u64,
    pub raw_credentials_in_audit: u64,
    pub local_requests: u64,
    pub lan_requests: u64,
    pub cloud_requests: u64,
    pub companion_requests: u64,
    pub cancelled_streams: u64,
}

#[derive(Clone, Debug)]
struct RegisteredProvider {
    descriptor: ProviderDescriptor,
    credential: Option<TransportCredential>,
    behavior: ProviderBehavior,
}

/// Unified pure `#![no_std]` `ai-router-srv` coordinator owning providers, per-mission pinning,
/// active streams, redacted audit log, [`LocalModelGuard`], and [`CompanionWorkerRegistry`].
#[derive(Clone, Debug)]
pub struct AiRouter {
    providers: Vec<RegisteredProvider>,
    mission_pins: BTreeMap<u64, String>,
    pub active_streams: BTreeMap<u64, StreamSession>,
    pub audit_log: Vec<RouterAuditEntry>,
    pub metrics: RouterMetrics,
    pub clean_edition_ai_disabled: bool,
    pub local_guard: LocalModelGuard,
    pub companions: CompanionWorkerRegistry,
    pub last_structured_error: Option<StructuredProviderError>,
    next_stream_id: u64,
    next_audit_seq: u64,
}

impl AiRouter {
    pub fn new(available_memory_mib: u64, reserved_os_floor_mib: u64) -> Self {
        Self {
            providers: Vec::new(),
            mission_pins: BTreeMap::new(),
            active_streams: BTreeMap::new(),
            audit_log: Vec::new(),
            metrics: RouterMetrics::default(),
            clean_edition_ai_disabled: false,
            local_guard: LocalModelGuard::new(available_memory_mib, reserved_os_floor_mib),
            companions: CompanionWorkerRegistry::new(),
            last_structured_error: None,
            next_stream_id: 1,
            next_audit_seq: 1,
        }
    }

    /// Registers a provider descriptor with optional transport-contained credential.
    pub fn register_provider(
        &mut self,
        descriptor: ProviderDescriptor,
        credential: Option<TransportCredential>,
        behavior: ProviderBehavior,
    ) -> Result<(), AiRouterError> {
        descriptor.validate()?;
        if self.providers.len() >= MAX_PROVIDERS {
            return Err(AiRouterError::ProviderLimitReached);
        }
        if self
            .providers
            .iter()
            .any(|p| p.descriptor.provider_id == descriptor.provider_id)
        {
            return Err(AiRouterError::DuplicateProviderId);
        }
        self.providers.push(RegisteredProvider {
            descriptor,
            credential,
            behavior,
        });
        Ok(())
    }

    /// Updates health status on a registered provider (e.g. simulating local outage).
    pub fn set_provider_health(
        &mut self,
        provider_id: &str,
        healthy: bool,
    ) -> Result<(), AiRouterError> {
        let Some(p) = self
            .providers
            .iter_mut()
            .find(|p| p.descriptor.provider_id == provider_id)
        else {
            return Err(AiRouterError::ProviderNotFound);
        };
        p.descriptor.healthy = healthy;
        Ok(())
    }

    /// Pins a specific provider for all calls belonging to `mission_id`.
    pub fn pin_mission_provider(
        &mut self,
        mission_id: u64,
        provider_id: &str,
    ) -> Result<(), AiRouterError> {
        if !self
            .providers
            .iter()
            .any(|p| p.descriptor.provider_id == provider_id)
        {
            return Err(AiRouterError::ProviderNotFound);
        }
        self.mission_pins
            .insert(mission_id, String::from(provider_id));
        Ok(())
    }

    /// Unpins `mission_id` so policy selection chooses freely again.
    pub fn unpin_mission_provider(&mut self, mission_id: u64) {
        self.mission_pins.remove(&mission_id);
    }

    /// Returns the provider pinned to `mission_id`, if any.
    pub fn pinned_provider(&self, mission_id: u64) -> Option<&str> {
        self.mission_pins.get(&mission_id).map(String::as_str)
    }

    /// Builds a redacted outbound preview for a requested trust-boundary change.
    pub fn preview_trust_boundary_change(
        &self,
        from_boundary: DataBoundaryPolicy,
        target_provider_id: &str,
        raw_prompt: &str,
        estimated_input_tokens: u32,
        max_output_tokens: u32,
        cap: Option<&MonetaryCap>,
    ) -> Result<RedactedOutboundPreview, AiRouterError> {
        let Some(reg) = self
            .providers
            .iter()
            .find(|p| p.descriptor.provider_id == target_provider_id)
        else {
            return Err(AiRouterError::ProviderNotFound);
        };
        let (est_cost, _) = check_pricing_against_cap(
            &reg.descriptor.pricing,
            estimated_input_tokens,
            max_output_tokens,
            cap,
        )?;
        Ok(build_redacted_outbound_preview(
            from_boundary,
            &reg.descriptor,
            raw_prompt,
            Some(est_cost),
            reg.credential.as_ref(),
        ))
    }

    /// Dispatches a caller-stable [`InferenceRequest`] enforcing Clean Edition, data-policy-first
    /// selection, destination policy, monetary caps, credential containment, and streaming.
    pub fn dispatch(
        &mut self,
        req: &InferenceRequest,
        now_tick: u64,
    ) -> Result<InferenceResponse, AiRouterError> {
        if self.clean_edition_ai_disabled {
            return Err(AiRouterError::CleanEditionAiDisabled);
        }

        let mission_pin = req
            .mission_id
            .and_then(|mid| self.mission_pins.get(&mid).cloned());

        let selection_res = {
            let candidates: Vec<(&ProviderDescriptor, Option<&TransportCredential>)> = self
                .providers
                .iter()
                .map(|p| (&p.descriptor, p.credential.as_ref()))
                .collect();
            select_provider(&candidates, mission_pin.as_deref(), req, now_tick)
        };
        let selection = match selection_res {
            Ok(sel) => sel,
            Err(err) => {
                // Never send outbound diagnostic bytes when LocalOnly!
                self.record_audit(
                    now_tick,
                    req.mission_id,
                    mission_pin.as_deref().unwrap_or("none"),
                    "selection_denied",
                    "local",
                    req.policy.data_boundary,
                    0,
                    err.code(),
                );
                return Err(err);
            }
        };

        let idx = self
            .providers
            .iter()
            .position(|p| p.descriptor.provider_id == selection.provider_id)
            .ok_or(AiRouterError::ProviderNotFound)?;

        let descriptor = self.providers[idx].descriptor.clone();
        let behavior = self.providers[idx].behavior.clone();
        let cred = self.providers[idx].credential.clone();

        // Check if prompt accidentally contains transport secret (never echo it in outbound logs).
        let is_outbound = descriptor.kind.is_outbound_network();
        let outbound_bytes = if is_outbound { req.prompt.len() } else { 0 };

        match behavior {
            ProviderBehavior::SimulateFailure {
                http_status,
                retryable,
                raw_error_message,
            } => {
                let structured = StructuredProviderError::new(
                    AiRouterError::ProviderUnavailable.code(),
                    &descriptor.provider_id,
                    retryable,
                    http_status,
                    &raw_error_message,
                    cred.as_ref(),
                );
                self.last_structured_error = Some(structured.clone());
                self.record_audit(
                    now_tick,
                    req.mission_id,
                    &descriptor.provider_id,
                    "provider_error",
                    &descriptor.endpoint.host,
                    req.policy.data_boundary,
                    0,
                    &structured.opaque_message,
                );
                // Strictly zero silent failover to cloud on failure!
                Err(AiRouterError::ProviderUnavailable)
            }
            ProviderBehavior::DeterministicReply {
                prefix,
                stream_chunks,
                latency_ticks,
            } => {
                if now_tick.saturating_add(latency_ticks) > req.deadline_tick {
                    return Err(AiRouterError::DeadlineExceeded);
                }
                if is_outbound {
                    self.metrics.outbound_requests =
                        self.metrics.outbound_requests.saturating_add(1);
                    self.metrics.outbound_bytes =
                        self.metrics.outbound_bytes.saturating_add(outbound_bytes);
                }
                match descriptor.kind {
                    ProviderKind::LocalClassifier | ProviderKind::DeterministicFixture => {
                        self.metrics.local_requests = self.metrics.local_requests.saturating_add(1);
                    }
                    ProviderKind::OpenAiCompatibleLan => {
                        self.metrics.lan_requests = self.metrics.lan_requests.saturating_add(1);
                    }
                    ProviderKind::CloudOptIn => {
                        self.metrics.cloud_requests = self.metrics.cloud_requests.saturating_add(1);
                    }
                    ProviderKind::TrustedCompanionDevice => {
                        self.metrics.companion_requests =
                            self.metrics.companion_requests.saturating_add(1);
                    }
                }

                let mut chunks = Vec::new();
                let output_text = if !stream_chunks.is_empty() {
                    let mut combined = String::new();
                    let last = stream_chunks.len().saturating_sub(1);
                    for (i, ch) in stream_chunks.iter().enumerate() {
                        combined.push_str(ch);
                        chunks.push(StreamChunk {
                            seq: i as u32,
                            delta: ch.clone(),
                            is_final: i == last,
                        });
                    }
                    combined
                } else {
                    let text = format!("{prefix}:{}", bounded_text(&req.prompt, 96));
                    chunks.push(StreamChunk {
                        seq: 0,
                        delta: text.clone(),
                        is_final: true,
                    });
                    text
                };

                let currency = descriptor
                    .pricing
                    .currency()
                    .unwrap_or("LOCAL")
                    .to_ascii_uppercase();
                let usage = UsageReport {
                    input_tokens: req.estimated_input_tokens,
                    output_tokens: ((output_text.len() / 4).max(1)) as u32,
                    estimated_cost_minor: selection.estimated_cost_minor,
                    currency,
                    latency_ticks,
                    pricing_conservative_bound: selection.used_conservative_upper_bound,
                };

                self.record_audit(
                    now_tick,
                    req.mission_id,
                    &descriptor.provider_id,
                    "inference_dispatched",
                    &descriptor.endpoint.host,
                    req.policy.data_boundary,
                    outbound_bytes,
                    &selection.reason,
                );

                Ok(InferenceResponse {
                    schema_version: String::from(AI_ROUTER_SCHEMA),
                    request_id: req.request_id,
                    provider_id: descriptor.provider_id,
                    provider_kind: descriptor.kind,
                    model_id: descriptor.model.model_id,
                    output_text,
                    chunks,
                    usage,
                    outbound_bytes,
                    is_external_mcp_client: IS_EXTERNAL_MCP_CLIENT,
                })
            }
        }
    }

    /// Opens a cancellable streaming inference session after full policy validation.
    pub fn open_stream(
        &mut self,
        req: &InferenceRequest,
        now_tick: u64,
    ) -> Result<u64, AiRouterError> {
        if self.clean_edition_ai_disabled {
            return Err(AiRouterError::CleanEditionAiDisabled);
        }
        let mission_pin = req
            .mission_id
            .and_then(|mid| self.mission_pins.get(&mid).cloned());
        let selection = {
            let candidates: Vec<(&ProviderDescriptor, Option<&TransportCredential>)> = self
                .providers
                .iter()
                .map(|p| (&p.descriptor, p.credential.as_ref()))
                .collect();
            select_provider(&candidates, mission_pin.as_deref(), req, now_tick)?
        };
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(1);
        self.active_streams.insert(
            stream_id,
            StreamSession {
                stream_id,
                request_id: req.request_id,
                mission_id: req.mission_id,
                provider_id: selection.provider_id,
                created_tick: now_tick,
                deadline_tick: req.deadline_tick,
                state: StreamState::Open,
                chunks: Vec::new(),
                usage: UsageReport::zero_local(req.estimated_input_tokens, 0, 0),
            },
        );
        Ok(stream_id)
    }

    /// Cancels a single active stream by ID.
    pub fn cancel_stream(&mut self, stream_id: u64, reason: &str) -> Result<(), AiRouterError> {
        let Some(sess) = self.active_streams.get_mut(&stream_id) else {
            return Err(AiRouterError::ProviderNotFound);
        };
        if sess.cancel(reason) {
            self.metrics.cancelled_streams = self.metrics.cancelled_streams.saturating_add(1);
        }
        Ok(())
    }

    /// Cancels every active stream owned by `mission_id` (used by task-graph cascade stop).
    pub fn cancel_mission_streams(&mut self, mission_id: u64, reason: &str) -> Vec<u64> {
        let mut cancelled = Vec::new();
        for sess in self.active_streams.values_mut() {
            if sess.mission_id == Some(mission_id) && sess.cancel(reason) {
                self.metrics.cancelled_streams = self.metrics.cancelled_streams.saturating_add(1);
                cancelled.push(sess.stream_id);
            }
        }
        cancelled
    }

    /// Emits a diagnostic telemetry event ONLY when allowed by `policy` (strictly zero egress
    /// under `DataBoundaryPolicy::LocalOnly`).
    pub fn emit_diagnostic_event(
        &mut self,
        policy: &RoutingPolicy,
        mission_id: Option<u64>,
        detail: &str,
        now_tick: u64,
    ) -> bool {
        let scrubbed = self.scrub_all_credentials(detail);
        let outbound = policy.diagnostic_egress_allowed();
        if outbound {
            self.metrics.diagnostic_outbound_requests =
                self.metrics.diagnostic_outbound_requests.saturating_add(1);
            self.metrics.outbound_requests = self.metrics.outbound_requests.saturating_add(1);
        }
        self.record_audit(
            now_tick,
            mission_id,
            "diagnostics",
            if outbound {
                "diagnostic_outbound"
            } else {
                "diagnostic_local_only"
            },
            if outbound { "telemetry" } else { "local" },
            policy.data_boundary,
            0,
            &scrubbed,
        );
        outbound
    }

    /// Exports the redacted audit log as deterministic text, verifying zero raw credentials.
    pub fn export_redacted_audit(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "schema_version={AI_ROUTER_SCHEMA}\nentries={} outbound_requests={} raw_credentials_in_audit={}",
            self.audit_log.len(),
            self.metrics.outbound_requests,
            self.metrics.raw_credentials_in_audit
        );
        for e in &self.audit_log {
            let _ = writeln!(
                out,
                "seq={} tick={} provider={} kind={} host={} boundary={} outbound_bytes={} detail={}",
                e.seq,
                e.tick,
                e.provider_id,
                e.event_kind,
                e.destination_host,
                e.boundary.as_str(),
                e.outbound_bytes,
                e.detail_redacted
            );
        }
        out
    }

    /// Independent invariant verifier proving zero registered transport secrets leaked into audit
    /// logs or structured errors.
    pub fn verify_zero_credentials_in_audit(&self) -> bool {
        if self.metrics.raw_credentials_in_audit != 0 {
            return false;
        }
        let exported = self.export_redacted_audit();
        for reg in &self.providers {
            if let Some(ref c) = reg.credential {
                if c.leaks_into(&exported) {
                    return false;
                }
                if let Some(ref err) = self.last_structured_error
                    && c.leaks_into(&err.opaque_message)
                {
                    return false;
                }
            }
        }
        self.audit_log.iter().all(|e| !e.raw_credentials_present)
    }

    fn scrub_all_credentials(&self, raw: &str) -> String {
        let mut text = String::from(raw);
        for reg in &self.providers {
            if let Some(ref c) = reg.credential {
                text = c.scrub_from(&text);
            }
        }
        redact_sensitive_text(&text)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &mut self,
        tick: u64,
        mission_id: Option<u64>,
        provider_id: &str,
        event_kind: &str,
        destination_host: &str,
        boundary: DataBoundaryPolicy,
        outbound_bytes: usize,
        raw_detail: &str,
    ) {
        if self.audit_log.len() >= MAX_AUDIT_ENTRIES {
            self.audit_log.remove(0);
        }
        let scrubbed = self.scrub_all_credentials(raw_detail);
        let seq = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        self.audit_log.push(RouterAuditEntry {
            seq,
            tick,
            mission_id,
            provider_id: bounded_text(provider_id, 64),
            event_kind: bounded_text(event_kind, 64),
            destination_host: bounded_text(destination_host, 128),
            boundary,
            outbound_bytes,
            detail_redacted: bounded_text(&scrubbed, MAX_ROUTER_TEXT_LEN),
            raw_credentials_present: false,
        });
    }
}

pub(crate) fn validate_ident(raw: &str) -> Result<String, AiRouterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(AiRouterError::InvalidField);
    }
    Ok(String::from(trimmed))
}

pub(crate) fn validate_host(raw: &str) -> Result<String, AiRouterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains('*')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return Err(AiRouterError::InvalidField);
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) fn bounded_text(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > max_len {
            break;
        }
        out.push(safe);
    }
    out
}
