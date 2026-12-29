// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Provider Contract for `ai-router-srv` (`#249` WP2, `rustic-ai-router-v1`).
//!
//! Defines the five strictly separated provider classes, capability/context/pricing contracts,
//! transport-contained credentials (zero raw credentials in logs, audit, or errors),
//! streaming/cancellation state, structured errors, and caller-stable request/response envelopes.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::receipts::redact_sensitive_text;

use super::policy_select::{DataBoundaryPolicy, RoutingPolicy, TrustBoundaryApproval};
use super::{
    AI_ROUTER_SCHEMA, AiRouterError, IS_EXTERNAL_MCP_CLIENT, MAX_ROUTER_TEXT_LEN,
    MAX_STREAM_CHUNKS, bounded_text, validate_host, validate_ident,
};

/// Provider classes supported by `ai-router-srv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProviderKind {
    LocalClassifier,
    DeterministicFixture,
    OpenAiCompatibleLan,
    CloudOptIn,
    TrustedCompanionDevice,
}

impl ProviderKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalClassifier => "local_classifier",
            Self::DeterministicFixture => "deterministic_fixture",
            Self::OpenAiCompatibleLan => "openai_compatible_lan",
            Self::CloudOptIn => "cloud_opt_in",
            Self::TrustedCompanionDevice => "trusted_companion_device",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_classifier" => Some(Self::LocalClassifier),
            "deterministic_fixture" => Some(Self::DeterministicFixture),
            "openai_compatible_lan" | "lan" => Some(Self::OpenAiCompatibleLan),
            "cloud_opt_in" | "cloud" => Some(Self::CloudOptIn),
            "trusted_companion_device" | "companion" => Some(Self::TrustedCompanionDevice),
            _ => None,
        }
    }

    /// Returns `true` for strictly on-device local providers requiring zero network egress.
    pub const fn is_local(self) -> bool {
        matches!(self, Self::LocalClassifier | Self::DeterministicFixture)
    }

    /// Returns `true` when invoking this provider performs outbound network communication.
    pub const fn is_outbound_network(self) -> bool {
        !self.is_local()
    }

    /// Minimum [`DataBoundaryPolicy`] required to invoke this provider.
    pub const fn required_boundary(self) -> DataBoundaryPolicy {
        match self {
            Self::LocalClassifier | Self::DeterministicFixture => DataBoundaryPolicy::LocalOnly,
            Self::OpenAiCompatibleLan => DataBoundaryPolicy::ExplicitLan,
            Self::CloudOptIn => DataBoundaryPolicy::CloudOptIn,
            Self::TrustedCompanionDevice => DataBoundaryPolicy::TrustedCompanion,
        }
    }
}

/// Capabilities and token limits advertised by a registered inference provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderCapabilities {
    pub supports_classification: bool,
    pub supports_generation: bool,
    pub supports_streaming: bool,
    pub supports_cancellation: bool,
    pub supports_structured_json: bool,
    pub supports_tool_calls: bool,
    pub max_context_tokens: u32,
    pub max_output_tokens: u32,
}

impl ProviderCapabilities {
    /// Conservative defaults for a low-cost on-device classifier.
    pub const fn local_classifier(max_context_tokens: u32) -> Self {
        Self {
            supports_classification: true,
            supports_generation: false,
            supports_streaming: false,
            supports_cancellation: true,
            supports_structured_json: true,
            supports_tool_calls: false,
            max_context_tokens,
            max_output_tokens: 256,
        }
    }

    /// Full generative capabilities with streaming and cancellation.
    pub const fn generative(max_context_tokens: u32, max_output_tokens: u32) -> Self {
        Self {
            supports_classification: true,
            supports_generation: true,
            supports_streaming: true,
            supports_cancellation: true,
            supports_structured_json: true,
            supports_tool_calls: true,
            max_context_tokens,
            max_output_tokens,
        }
    }
}

/// Pricing model used for deterministic preflight cost checks under a monetary cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PricingModel {
    /// Local / fixture inference with zero billed monetary cost.
    ZeroLocal,
    /// Known per-1,000-token rates in integer minor currency units (e.g. micro-cents or cents).
    KnownRate {
        input_per_1k_minor: u64,
        output_per_1k_minor: u64,
        currency: String,
    },
    /// Unknown exact rate, but bounded by a conservative upper bound per request.
    ConservativeUpperBound {
        max_request_cost_minor: u64,
        currency: String,
    },
    /// Unknown pricing with no conservative upper bound; rejected under a hard monetary cap.
    Unknown,
}

impl PricingModel {
    pub fn currency(&self) -> Option<&str> {
        match self {
            Self::ZeroLocal => Some("LOCAL"),
            Self::KnownRate { currency, .. } | Self::ConservativeUpperBound { currency, .. } => {
                Some(currency.as_str())
            }
            Self::Unknown => None,
        }
    }
}

/// Versioned model identity attached to a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelIdentity {
    pub model_id: String,
    pub family: String,
    pub version: String,
    pub digest_sha256: String,
}

impl ModelIdentity {
    pub fn validate(&self) -> Result<(), AiRouterError> {
        let _ = validate_ident(&self.model_id)?;
        let _ = validate_ident(&self.family)?;
        if self.version.trim().is_empty() || self.version.len() > 64 {
            return Err(AiRouterError::InvalidField);
        }
        if !self.digest_sha256.is_empty() && !is_valid_sha256_hex(&self.digest_sha256) {
            return Err(AiRouterError::InvalidField);
        }
        Ok(())
    }
}

/// Network/local endpoint descriptor for a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub tls_required: bool,
    pub is_loopback_or_local: bool,
    pub is_rfc1918_lan: bool,
}

impl ProviderEndpoint {
    /// Local in-process / loopback endpoint (`localhost`, zero network egress).
    pub fn local_in_process() -> Self {
        Self {
            host: String::from("localhost"),
            port: 0,
            path: String::from("/local"),
            tls_required: false,
            is_loopback_or_local: true,
            is_rfc1918_lan: false,
        }
    }

    /// Explicit RFC-1918 LAN endpoint (e.g. `192.168.1.50:8080`).
    pub fn lan(host: &str, port: u16, tls_required: bool) -> Self {
        Self {
            host: String::from(host),
            port,
            path: String::from("/v1/chat/completions"),
            tls_required,
            is_loopback_or_local: false,
            is_rfc1918_lan: true,
        }
    }

    /// Explicit HTTPS cloud endpoint.
    pub fn cloud(host: &str, port: u16) -> Self {
        Self {
            host: String::from(host),
            port,
            path: String::from("/v1/responses"),
            tls_required: true,
            is_loopback_or_local: false,
            is_rfc1918_lan: false,
        }
    }

    /// Trusted paired companion-device endpoint.
    pub fn companion(device_host: &str, port: u16) -> Self {
        Self {
            host: String::from(device_host),
            port,
            path: String::from("/companion/v1/infer"),
            tls_required: true,
            is_loopback_or_local: false,
            is_rfc1918_lan: true,
        }
    }
}

/// Transport-contained credential material.
///
/// Structural invariant: raw secrets live strictly inside transport and NEVER appear in
/// `Debug`, audit entries, outbound previews, or structured provider errors.
#[derive(Clone, PartialEq, Eq)]
pub struct TransportCredential {
    pub handle_id: String,
    pub scheme: String,
    secret_material: String,
    secret_fingerprint_hex: String,
}

impl TransportCredential {
    /// Creates an isolated transport credential; computes a one-way SHA-256 fingerprint
    /// for telemetry correlation without storing or printing the raw secret outside transport.
    pub fn new(handle_id: &str, scheme: &str, raw_secret: &str) -> Result<Self, AiRouterError> {
        let handle = validate_ident(handle_id)?;
        let scheme_clean = validate_ident(scheme)?;
        if raw_secret.trim().is_empty() {
            return Err(AiRouterError::InvalidField);
        }
        let digest = sha256(raw_secret.as_bytes());
        let fp = hex_encode_digest(&digest);
        Ok(Self {
            handle_id: handle,
            scheme: scheme_clean,
            secret_material: String::from(raw_secret),
            secret_fingerprint_hex: String::from(&fp[..16]),
        })
    }

    /// Opaque short fingerprint safe for audit logs.
    pub fn fingerprint(&self) -> &str {
        &self.secret_fingerprint_hex
    }

    /// Returns `true` if `text` accidentally contains the raw secret material.
    pub(crate) fn leaks_into(&self, text: &str) -> bool {
        !self.secret_material.is_empty() && text.contains(self.secret_material.as_str())
    }

    /// Scrubs this transport credential's raw material from any string before logging/preview.
    pub(crate) fn scrub_from(&self, text: &str) -> String {
        if self.secret_material.is_empty() {
            return String::from(text);
        }
        text.replace(self.secret_material.as_str(), "[REDACTED:transport-cred]")
    }
}

impl fmt::Debug for TransportCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportCredential")
            .field("handle_id", &self.handle_id)
            .field("scheme", &self.scheme)
            .field("secret_material", &"[REDACTED]")
            .field("secret_fingerprint_hex", &self.secret_fingerprint_hex)
            .finish()
    }
}

/// Complete validated provider registration descriptor (`rustic-ai-router-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderDescriptor {
    pub schema_version: String,
    pub provider_id: String,
    pub kind: ProviderKind,
    pub model: ModelIdentity,
    pub capabilities: ProviderCapabilities,
    pub endpoint: ProviderEndpoint,
    pub pricing: PricingModel,
    pub allowed_redirect_hosts: Vec<String>,
    pub healthy: bool,
    /// Structural invariant: `ai-router-srv` providers are strictly separate from external
    /// MCP clients (`is_external_mcp_client` MUST be `false`).
    pub is_external_mcp_client: bool,
}

impl ProviderDescriptor {
    /// Validates every structural invariant on the provider descriptor.
    pub fn validate(&self) -> Result<(), AiRouterError> {
        if self.schema_version != AI_ROUTER_SCHEMA {
            return Err(AiRouterError::InvalidSchemaVersion);
        }
        if self.is_external_mcp_client != IS_EXTERNAL_MCP_CLIENT {
            return Err(AiRouterError::ExternalMcpClientForbidden);
        }
        let _ = validate_ident(&self.provider_id)?;
        self.model.validate()?;
        if self.capabilities.max_context_tokens == 0 {
            return Err(AiRouterError::InvalidField);
        }
        let host = validate_host(&self.endpoint.host)?;
        if self.kind.is_local() && !self.endpoint.is_loopback_or_local {
            return Err(AiRouterError::DestinationPolicyViolation);
        }
        if self.kind == ProviderKind::CloudOptIn
            && (!self.endpoint.tls_required || is_loopback_host(&host))
        {
            return Err(AiRouterError::DestinationPolicyViolation);
        }
        for rhost in &self.allowed_redirect_hosts {
            let _ = validate_host(rhost)?;
        }
        Ok(())
    }
}

/// Caller-stable inference request routed identically regardless of active provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceRequest {
    pub request_id: u64,
    pub mission_id: Option<u64>,
    pub caller_app: String,
    pub prompt: String,
    pub estimated_input_tokens: u32,
    pub max_output_tokens: u32,
    pub requires_generation: bool,
    pub requires_streaming: bool,
    pub requires_structured_json: bool,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub policy: RoutingPolicy,
    pub trust_approval: Option<TrustBoundaryApproval>,
    /// Optional simulated redirect host (used by transport/tests to verify redirect enforcement).
    pub redirect_target_host: Option<String>,
    /// Optional simulated retry host (used by transport/tests to verify retry enforcement).
    pub retry_target_host: Option<String>,
}

impl InferenceRequest {
    /// Creates a minimal local-only inference request with fail-closed defaults.
    pub fn local_only(
        request_id: u64,
        mission_id: Option<u64>,
        caller_app: &str,
        prompt: &str,
        created_tick: u64,
        deadline_tick: u64,
    ) -> Self {
        Self {
            request_id,
            mission_id,
            caller_app: String::from(caller_app),
            prompt: String::from(prompt),
            estimated_input_tokens: ((prompt.len() / 4).max(1)) as u32,
            max_output_tokens: 128,
            requires_generation: false,
            requires_streaming: false,
            requires_structured_json: false,
            created_tick,
            deadline_tick,
            policy: RoutingPolicy::local_only(),
            trust_approval: None,
            redirect_target_host: None,
            retry_target_host: None,
        }
    }
}

/// Usage and cost report returned by a provider invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageReport {
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub estimated_cost_minor: u64,
    pub currency: String,
    pub latency_ticks: u64,
    pub pricing_conservative_bound: bool,
}

impl UsageReport {
    pub fn zero_local(input_tokens: u32, output_tokens: u32, latency_ticks: u64) -> Self {
        Self {
            input_tokens,
            output_tokens,
            estimated_cost_minor: 0,
            currency: String::from("LOCAL"),
            latency_ticks,
            pricing_conservative_bound: false,
        }
    }
}

/// One deterministic streamed chunk from an active provider stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamChunk {
    pub seq: u32,
    pub delta: String,
    pub is_final: bool,
}

/// Lifecycle state of a tracked provider stream session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamState {
    Open,
    Streaming,
    Completed,
    Cancelled { reason: String },
    TimedOut,
    Failed { error_code: String },
}

impl StreamState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Streaming => "streaming",
            Self::Completed => "completed",
            Self::Cancelled { .. } => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Failed { .. } => "failed",
        }
    }

    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Open | Self::Streaming)
    }
}

/// Tracked streaming inference session supporting cancellation and deadline fencing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSession {
    pub stream_id: u64,
    pub request_id: u64,
    pub mission_id: Option<u64>,
    pub provider_id: String,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub state: StreamState,
    pub chunks: Vec<StreamChunk>,
    pub usage: UsageReport,
}

impl StreamSession {
    /// Appends a streamed chunk while enforcing deadline and bounded chunk count.
    pub fn push_chunk(
        &mut self,
        delta: &str,
        is_final: bool,
        now_tick: u64,
    ) -> Result<(), AiRouterError> {
        if !self.state.is_active() {
            return Err(AiRouterError::RequestCancelled);
        }
        if now_tick > self.deadline_tick {
            self.state = StreamState::TimedOut;
            return Err(AiRouterError::DeadlineExceeded);
        }
        if self.chunks.len() >= MAX_STREAM_CHUNKS {
            return Err(AiRouterError::CapacityExceeded);
        }
        let seq = self.chunks.len() as u32;
        self.chunks.push(StreamChunk {
            seq,
            delta: bounded_text(delta, MAX_ROUTER_TEXT_LEN),
            is_final,
        });
        self.state = if is_final {
            StreamState::Completed
        } else {
            StreamState::Streaming
        };
        Ok(())
    }

    /// Cancels this stream immediately and records the redacted reason.
    pub fn cancel(&mut self, reason: &str) -> bool {
        if !self.state.is_active() {
            return false;
        }
        self.state = StreamState::Cancelled {
            reason: bounded_text(&redact_sensitive_text(reason), MAX_ROUTER_TEXT_LEN),
        };
        true
    }
}

/// Structured, strictly credential-redacted provider error envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructuredProviderError {
    pub code: &'static str,
    pub provider_id: String,
    pub retryable: bool,
    pub http_status: Option<u16>,
    pub opaque_message: String,
}

impl StructuredProviderError {
    pub fn new(
        code: &'static str,
        provider_id: &str,
        retryable: bool,
        http_status: Option<u16>,
        raw_message: &str,
        cred: Option<&TransportCredential>,
    ) -> Self {
        let scrubbed = match cred {
            Some(c) => c.scrub_from(raw_message),
            None => String::from(raw_message),
        };
        Self {
            code,
            provider_id: bounded_text(provider_id, 64),
            retryable,
            http_status,
            opaque_message: bounded_text(&redact_sensitive_text(&scrubbed), MAX_ROUTER_TEXT_LEN),
        }
    }
}

/// Successful inference response returned to the caller identically across providers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InferenceResponse {
    pub schema_version: String,
    pub request_id: u64,
    pub provider_id: String,
    pub provider_kind: ProviderKind,
    pub model_id: String,
    pub output_text: String,
    pub chunks: Vec<StreamChunk>,
    pub usage: UsageReport,
    pub outbound_bytes: usize,
    pub is_external_mcp_client: bool,
}

/// Deterministic provider response behavior for registered providers in `#![no_std]` runtime/tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderBehavior {
    /// Deterministic successful reply formatted from a fixed template + prompt preview.
    DeterministicReply {
        prefix: String,
        stream_chunks: Vec<String>,
        latency_ticks: u64,
    },
    /// Simulates a structured provider outage/error (never leaks raw credentials).
    SimulateFailure {
        http_status: Option<u16>,
        retryable: bool,
        raw_error_message: String,
    },
}

impl Default for ProviderBehavior {
    fn default() -> Self {
        Self::DeterministicReply {
            prefix: String::from("ok"),
            stream_chunks: Vec::new(),
            latency_ticks: 5,
        }
    }
}

/// Returns `true` for strictly 64-character ASCII hex SHA-256 digests.
pub(crate) fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` if `host` refers to local loopback (`localhost`, `127.0.0.1`, `::1`).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower == "[::1]"
}

/// Returns `true` if `host` looks like an RFC-1918 LAN IPv4 address or `.local`/`.lan` host.
pub(crate) fn is_lan_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower.starts_with("10.")
        || lower.starts_with("192.168.")
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || is_172_private(&lower)
}

fn is_172_private(host: &str) -> bool {
    let Some(rest) = host.strip_prefix("172.") else {
        return false;
    };
    let Some((octet, _)) = rest.split_once('.') else {
        return false;
    };
    octet.parse::<u8>().is_ok_and(|o| (16..=31).contains(&o))
}
