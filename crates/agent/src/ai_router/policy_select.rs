// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Data-Policy-First Selection, Trust-Boundary Approval, Destination Policy,
//! and Hard Monetary Cap Enforcement (`#249` WP2, `rustic-ai-router-v1`).
//!
//! Core guarantees:
//! - **Data policy FIRST:** `DataBoundaryPolicy::LocalOnly` filters providers before capability
//!   or fallback selection and guarantees `outbound_requests == 0` including fallback & diagnostics.
//! - **Zero silent local-to-cloud failover:** Moving across a trust boundary requires a
//!   [`RedactedOutboundPreview`] and a hardware-confirmed [`TrustBoundaryApproval`] bound by
//!   SHA-256 digest and finite expiry.
//! - **Destination policy on redirects & retries:** Initial hosts, redirect targets, and retry
//!   targets are re-validated against policy and provider allowlists.
//! - **Unknown pricing rejected under hard monetary caps:** [`PricingModel::Unknown`] fails
//!   closed with [`AiRouterError::UnknownPricingUnderHardCap`] unless a conservative upper bound
//!   exists and fits within the remaining cap.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::object_offer::{DlpGate, OfferDestination};
use crate::receipts::redact_sensitive_text;

use super::contract::{
    InferenceRequest, PricingModel, ProviderDescriptor, ProviderEndpoint, ProviderKind,
    TransportCredential,
};
use super::{AI_ROUTER_SCHEMA, AiRouterError, MAX_OUTBOUND_PREVIEW_BYTES, validate_host};

/// Data-boundary policy evaluated BEFORE any provider capability or fallback preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataBoundaryPolicy {
    /// Strictly local on-device inference; guarantees `outbound_requests == 0`.
    LocalOnly,
    /// Explicit local-area-network OpenAI-compatible endpoint allowlist.
    ExplicitLan,
    /// Explicit opt-in cloud endpoint with redacted preview + human approval.
    CloudOptIn,
    /// Explicitly paired and mutually authenticated companion device.
    TrustedCompanion,
}

impl DataBoundaryPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::ExplicitLan => "explicit_lan",
            Self::CloudOptIn => "cloud_opt_in",
            Self::TrustedCompanion => "trusted_companion",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local_only" | "local" => Some(Self::LocalOnly),
            "explicit_lan" | "lan" => Some(Self::ExplicitLan),
            "cloud_opt_in" | "cloud" => Some(Self::CloudOptIn),
            "trusted_companion" | "companion" => Some(Self::TrustedCompanion),
            _ => None,
        }
    }

    pub const fn is_strictly_local(self) -> bool {
        matches!(self, Self::LocalOnly)
    }

    /// Returns `true` when `kind` is permitted directly under this data boundary policy.
    pub const fn allows_provider_kind(self, kind: ProviderKind) -> bool {
        match self {
            Self::LocalOnly => kind.is_local(),
            Self::ExplicitLan => {
                kind.is_local() || matches!(kind, ProviderKind::OpenAiCompatibleLan)
            }
            Self::TrustedCompanion => {
                kind.is_local() || matches!(kind, ProviderKind::TrustedCompanionDevice)
            }
            Self::CloudOptIn => true,
        }
    }

    /// Monotonic exposure rank used to detect trust-boundary widening.
    pub const fn exposure_rank(self) -> u8 {
        match self {
            Self::LocalOnly => 0,
            Self::TrustedCompanion => 1,
            Self::ExplicitLan => 2,
            Self::CloudOptIn => 3,
        }
    }
}

/// Hard or soft monetary cap enforced before dispatching paid inference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonetaryCap {
    pub max_cost_minor: u64,
    pub spent_minor: u64,
    pub currency: String,
    pub hard_cap: bool,
}

impl MonetaryCap {
    pub fn hard(max_cost_minor: u64, currency: &str) -> Self {
        Self {
            max_cost_minor,
            spent_minor: 0,
            currency: String::from(currency),
            hard_cap: true,
        }
    }

    pub const fn remaining_minor(&self) -> u64 {
        self.max_cost_minor.saturating_sub(self.spent_minor)
    }
}

/// Per-request or per-mission routing policy evaluated strictly data-policy-first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingPolicy {
    pub data_boundary: DataBoundaryPolicy,
    /// Ignored under `LocalOnly`; even when set on higher boundaries, never silently switches
    /// from local to cloud without an explicit [`TrustBoundaryApproval`].
    pub allow_fallback_to_cloud: bool,
    /// Forced `false` under `LocalOnly` so diagnostic egress is strictly `0`.
    pub allow_diagnostic_egress: bool,
    /// Explicit destination host allowlist enforced on initial calls, redirects, and retries.
    pub allowed_hosts: Vec<String>,
    pub monetary_cap: Option<MonetaryCap>,
    pub pinned_provider_id: Option<String>,
    pub prefer_low_cost_classifier: bool,
}

impl RoutingPolicy {
    /// Fail-closed local-only routing policy (`outbound_requests == 0`).
    pub fn local_only() -> Self {
        Self {
            data_boundary: DataBoundaryPolicy::LocalOnly,
            allow_fallback_to_cloud: false,
            allow_diagnostic_egress: false,
            allowed_hosts: Vec::new(),
            monetary_cap: None,
            pinned_provider_id: None,
            prefer_low_cost_classifier: true,
        }
    }

    /// Explicit LAN policy bound to concrete host allowlist.
    pub fn explicit_lan(allowed_hosts: Vec<String>) -> Self {
        Self {
            data_boundary: DataBoundaryPolicy::ExplicitLan,
            allow_fallback_to_cloud: false,
            allow_diagnostic_egress: false,
            allowed_hosts,
            monetary_cap: None,
            pinned_provider_id: None,
            prefer_low_cost_classifier: true,
        }
    }

    /// Explicit cloud opt-in policy bound to concrete host allowlist and optional cap.
    pub fn cloud_opt_in(allowed_hosts: Vec<String>, monetary_cap: Option<MonetaryCap>) -> Self {
        Self {
            data_boundary: DataBoundaryPolicy::CloudOptIn,
            allow_fallback_to_cloud: false,
            allow_diagnostic_egress: false,
            allowed_hosts,
            monetary_cap,
            pinned_provider_id: None,
            prefer_low_cost_classifier: false,
        }
    }

    /// Trusted companion-device policy.
    pub fn trusted_companion(allowed_hosts: Vec<String>) -> Self {
        Self {
            data_boundary: DataBoundaryPolicy::TrustedCompanion,
            allow_fallback_to_cloud: false,
            allow_diagnostic_egress: false,
            allowed_hosts,
            monetary_cap: None,
            pinned_provider_id: None,
            prefer_low_cost_classifier: true,
        }
    }

    /// Returns `true` only when diagnostic egress is explicitly permitted AND policy is non-local.
    pub const fn diagnostic_egress_allowed(&self) -> bool {
        !self.data_boundary.is_strictly_local() && self.allow_diagnostic_egress
    }
}

/// Redacted preview presented to the user before authorizing a trust-boundary change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedOutboundPreview {
    pub schema_version: String,
    pub from_boundary: DataBoundaryPolicy,
    pub to_boundary: DataBoundaryPolicy,
    pub target_provider_id: String,
    pub target_host: String,
    pub redacted_payload: String,
    pub redacted_secret_count: usize,
    pub preview_digest_hex: String,
    pub estimated_cost_minor: Option<u64>,
}

/// Hardware-confirmed explicit human approval authorizing a single trust-boundary transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustBoundaryApproval {
    pub approval_id: u64,
    pub mission_id: Option<u64>,
    pub from_boundary: DataBoundaryPolicy,
    pub to_boundary: DataBoundaryPolicy,
    pub target_provider_id: String,
    pub target_host: String,
    pub preview_digest_hex: String,
    pub approved_by_human: String,
    /// `ADR-0007`: trust-boundary upgrades require hardware-confirmed human approval.
    pub hardware_confirmed: bool,
    pub issued_tick: u64,
    pub expires_tick: u64,
}

/// Deterministic provider selection decision returned by [`select_provider`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectionDecision {
    pub provider_id: String,
    pub provider_kind: ProviderKind,
    pub estimated_cost_minor: u64,
    pub used_conservative_upper_bound: bool,
    pub boundary_transition_approved: bool,
    pub reason: String,
}

/// Builds a strictly redacted outbound preview bound by SHA-256 for trust-boundary approval.
pub fn build_redacted_outbound_preview(
    from_boundary: DataBoundaryPolicy,
    provider: &ProviderDescriptor,
    raw_prompt: &str,
    estimated_cost_minor: Option<u64>,
    cred: Option<&TransportCredential>,
) -> RedactedOutboundPreview {
    let scrubbed_cred = match cred {
        Some(c) => c.scrub_from(raw_prompt),
        None => String::from(raw_prompt),
    };
    let redacted = redact_sensitive_text(&scrubbed_cred);
    let dlp = DlpGate::new();
    let scan = dlp.scan_outbound(
        "/workspace/prompt",
        &scrubbed_cred,
        OfferDestination::RemoteModel,
        true,
    );
    let mut final_payload = redacted;
    if final_payload.len() > MAX_OUTBOUND_PREVIEW_BYTES {
        let mut cut = MAX_OUTBOUND_PREVIEW_BYTES;
        while cut > 0 && !final_payload.is_char_boundary(cut) {
            cut -= 1;
        }
        final_payload.truncate(cut);
    }
    let to_boundary = provider.kind.required_boundary();
    let digest = compute_preview_digest(
        from_boundary,
        to_boundary,
        &provider.provider_id,
        &provider.endpoint.host,
        &final_payload,
    );
    RedactedOutboundPreview {
        schema_version: String::from(AI_ROUTER_SCHEMA),
        from_boundary,
        to_boundary,
        target_provider_id: provider.provider_id.clone(),
        target_host: provider.endpoint.host.clone(),
        redacted_payload: final_payload,
        redacted_secret_count: scan.findings.len(),
        preview_digest_hex: hex_encode_digest(&digest),
        estimated_cost_minor,
    }
}

/// Computes the deterministic SHA-256 digest pinning a [`RedactedOutboundPreview`].
pub fn compute_preview_digest(
    from_boundary: DataBoundaryPolicy,
    to_boundary: DataBoundaryPolicy,
    target_provider_id: &str,
    target_host: &str,
    redacted_payload: &str,
) -> [u8; 32] {
    let mut canonical = String::new();
    let _ = writeln!(
        canonical,
        "{AI_ROUTER_SCHEMA}\nfrom={}\nto={}\nprovider={}\nhost={}\nlen={}\n{}",
        from_boundary.as_str(),
        to_boundary.as_str(),
        target_provider_id,
        target_host.to_ascii_lowercase(),
        redacted_payload.len(),
        redacted_payload
    );
    sha256(canonical.as_bytes())
}

/// Validates an explicit [`TrustBoundaryApproval`] against the preview, mission, and clock.
pub fn validate_trust_boundary_approval(
    approval: &TrustBoundaryApproval,
    preview: &RedactedOutboundPreview,
    mission_id: Option<u64>,
    now_tick: u64,
) -> Result<(), AiRouterError> {
    if !approval.hardware_confirmed {
        return Err(AiRouterError::HardwareConfirmationRequired);
    }
    if approval.approved_by_human.trim().is_empty() {
        return Err(AiRouterError::TrustBoundaryApprovalInvalid);
    }
    if approval.expires_tick <= approval.issued_tick || now_tick >= approval.expires_tick {
        return Err(AiRouterError::TrustBoundaryApprovalExpired);
    }
    if approval.mission_id != mission_id {
        return Err(AiRouterError::TrustBoundaryApprovalInvalid);
    }
    if approval.from_boundary != preview.from_boundary
        || approval.to_boundary != preview.to_boundary
        || approval.target_provider_id != preview.target_provider_id
        || !approval
            .target_host
            .eq_ignore_ascii_case(&preview.target_host)
    {
        return Err(AiRouterError::TrustBoundaryApprovalInvalid);
    }
    if approval.preview_digest_hex != preview.preview_digest_hex {
        return Err(AiRouterError::TrustBoundaryPreviewDigestMismatch);
    }
    Ok(())
}

/// Estimates cost and enforces hard monetary caps fail-closed.
///
/// Rejects [`PricingModel::Unknown`] under a hard monetary cap (`UnknownPricingUnderHardCap`)
/// unless a conservative upper bound (`PricingModel::ConservativeUpperBound`) exists and fits.
pub fn check_pricing_against_cap(
    pricing: &PricingModel,
    estimated_input_tokens: u32,
    max_output_tokens: u32,
    cap: Option<&MonetaryCap>,
) -> Result<(u64, bool), AiRouterError> {
    let (est_cost, is_conservative, currency) = match pricing {
        PricingModel::ZeroLocal => (0u64, false, Some("LOCAL")),
        PricingModel::KnownRate {
            input_per_1k_minor,
            output_per_1k_minor,
            currency,
        } => {
            let in_blocks = u64::from(estimated_input_tokens).div_ceil(1000).max(1);
            let out_blocks = u64::from(max_output_tokens).div_ceil(1000).max(1);
            let in_cost = in_blocks.saturating_mul(*input_per_1k_minor);
            let out_cost = out_blocks.saturating_mul(*output_per_1k_minor);
            (
                in_cost.saturating_add(out_cost),
                false,
                Some(currency.as_str()),
            )
        }
        PricingModel::ConservativeUpperBound {
            max_request_cost_minor,
            currency,
        } => (*max_request_cost_minor, true, Some(currency.as_str())),
        PricingModel::Unknown => {
            if cap.is_some_and(|c| c.hard_cap) {
                return Err(AiRouterError::UnknownPricingUnderHardCap);
            }
            return Ok((0, false));
        }
    };

    if let Some(c) = cap
        && est_cost > 0
    {
        if let Some(cur) = currency
            && cur != "LOCAL"
            && !cur.eq_ignore_ascii_case(&c.currency)
        {
            return Err(AiRouterError::MonetaryCapExceeded);
        }
        if c.hard_cap && est_cost > c.remaining_minor() {
            return Err(AiRouterError::MonetaryCapExceeded);
        }
    }
    Ok((est_cost, is_conservative))
}

/// Validates initial host, redirect host, and retry host against policy and provider allowlists.
pub fn validate_destination_policy(
    provider: &ProviderDescriptor,
    policy: &RoutingPolicy,
    redirect_host: Option<&str>,
    retry_host: Option<&str>,
) -> Result<(), AiRouterError> {
    if provider.kind.is_local() {
        if redirect_host.is_some() || retry_host.is_some() {
            return Err(AiRouterError::DestinationPolicyViolation);
        }
        return Ok(());
    }

    let initial_host = validate_host(&provider.endpoint.host)?;
    if !policy.allowed_hosts.is_empty() && !host_in_list(&initial_host, &policy.allowed_hosts) {
        return Err(AiRouterError::DestinationPolicyViolation);
    }

    if let Some(rhost_raw) = redirect_host {
        let rhost = validate_host(rhost_raw)?;
        let provider_allows =
            rhost == initial_host || host_in_list(&rhost, &provider.allowed_redirect_hosts);
        let policy_allows =
            policy.allowed_hosts.is_empty() || host_in_list(&rhost, &policy.allowed_hosts);
        if !provider_allows || !policy_allows {
            return Err(AiRouterError::RedirectHostNotAllowed);
        }
    }

    if let Some(retry_raw) = retry_host {
        let rhost = validate_host(retry_raw)?;
        let policy_allows =
            policy.allowed_hosts.is_empty() || host_in_list(&rhost, &policy.allowed_hosts);
        if rhost != initial_host || !policy_allows {
            return Err(AiRouterError::RetryDestinationMismatch);
        }
    }
    Ok(())
}

/// Evaluates data-policy-first provider selection without performing network egress.
pub fn select_provider(
    providers: &[(&ProviderDescriptor, Option<&TransportCredential>)],
    mission_pinned_id: Option<&str>,
    req: &InferenceRequest,
    now_tick: u64,
) -> Result<SelectionDecision, AiRouterError> {
    if req.deadline_tick <= req.created_tick || now_tick >= req.deadline_tick {
        return Err(AiRouterError::DeadlineExceeded);
    }

    let effective_pin = req
        .policy
        .pinned_provider_id
        .as_deref()
        .or(mission_pinned_id);

    if let Some(pin_id) = effective_pin {
        let Some(&(desc, cred)) = providers.iter().find(|(p, _)| p.provider_id == pin_id) else {
            return Err(AiRouterError::ProviderNotFound);
        };
        return evaluate_candidate(desc, cred, req, now_tick, true);
    }

    let mut eligible: Vec<(&ProviderDescriptor, SelectionDecision)> = Vec::new();
    let mut saw_local_unhealthy = false;
    let mut saw_cloud_only = false;
    let mut last_err: Option<AiRouterError> = None;

    for &(desc, cred) in providers {
        if req.policy.data_boundary.is_strictly_local() && !desc.kind.is_local() {
            saw_cloud_only = true;
            // Even if caller supplied an explicit trust-boundary approval to upgrade out of LocalOnly,
            // only permit when the approval targets this exact provider and passes validation.
            if let Some(ref approval) = req.trust_approval
                && approval.target_provider_id == desc.provider_id
            {
                match evaluate_candidate(desc, cred, req, now_tick, false) {
                    Ok(decision) => eligible.push((desc, decision)),
                    Err(e) => last_err = Some(e),
                }
            }
            continue;
        }

        if desc.kind.is_local() && !desc.healthy {
            saw_local_unhealthy = true;
            continue;
        }

        match evaluate_candidate(desc, cred, req, now_tick, false) {
            Ok(decision) => eligible.push((desc, decision)),
            Err(e) => last_err = Some(e),
        }
    }

    if eligible.is_empty() {
        if let Some(err) = last_err
            && req.trust_approval.is_some()
        {
            return Err(err);
        }
        if req.policy.data_boundary.is_strictly_local() && saw_local_unhealthy && saw_cloud_only {
            return Err(AiRouterError::SilentCloudFailoverForbidden);
        }
        return Err(last_err.unwrap_or(AiRouterError::ProviderUnavailable));
    }

    // Deterministic priority:
    // 1. Prefer strictly local providers first (and LocalClassifier when generation isn't needed).
    // 2. Lowest exposure rank, then lowest estimated cost, then lexicographical provider_id.
    eligible.sort_by(|(a_desc, a_dec), (b_desc, b_dec)| {
        let a_cls = u8::from(
            !(req.policy.prefer_low_cost_classifier
                && !req.requires_generation
                && a_desc.kind == ProviderKind::LocalClassifier),
        );
        let b_cls = u8::from(
            !(req.policy.prefer_low_cost_classifier
                && !req.requires_generation
                && b_desc.kind == ProviderKind::LocalClassifier),
        );
        a_cls
            .cmp(&b_cls)
            .then_with(|| {
                a_desc
                    .kind
                    .required_boundary()
                    .exposure_rank()
                    .cmp(&b_desc.kind.required_boundary().exposure_rank())
            })
            .then_with(|| a_dec.estimated_cost_minor.cmp(&b_dec.estimated_cost_minor))
            .then_with(|| a_desc.provider_id.cmp(&b_desc.provider_id))
    });

    Ok(eligible.remove(0).1)
}

fn evaluate_candidate(
    desc: &ProviderDescriptor,
    cred: Option<&TransportCredential>,
    req: &InferenceRequest,
    now_tick: u64,
    is_pinned: bool,
) -> Result<SelectionDecision, AiRouterError> {
    if !desc.healthy {
        return Err(AiRouterError::ProviderUnavailable);
    }

    let mut boundary_transition_approved = false;
    if !req.policy.data_boundary.allows_provider_kind(desc.kind) {
        // Trust-boundary widening (e.g. LocalOnly -> CloudOptIn) is NEVER silent.
        let Some(ref approval) = req.trust_approval else {
            return Err(if req.policy.data_boundary.is_strictly_local() {
                if desc.kind == ProviderKind::CloudOptIn {
                    AiRouterError::SilentCloudFailoverForbidden
                } else {
                    AiRouterError::LocalOnlyPolicyViolation
                }
            } else {
                AiRouterError::TrustBoundaryApprovalRequired
            });
        };
        let (est_preview_cost, _) = check_pricing_against_cap(
            &desc.pricing,
            req.estimated_input_tokens,
            req.max_output_tokens,
            req.policy.monetary_cap.as_ref(),
        )?;
        let preview = build_redacted_outbound_preview(
            req.policy.data_boundary,
            desc,
            &req.prompt,
            Some(est_preview_cost),
            cred,
        );
        validate_trust_boundary_approval(approval, &preview, req.mission_id, now_tick)?;
        boundary_transition_approved = true;
    }

    validate_capabilities(desc, req)?;
    let (est_cost, used_bound) = check_pricing_against_cap(
        &desc.pricing,
        req.estimated_input_tokens,
        req.max_output_tokens,
        req.policy.monetary_cap.as_ref(),
    )?;
    validate_destination_policy(
        desc,
        &req.policy,
        req.redirect_target_host.as_deref(),
        req.retry_target_host.as_deref(),
    )?;

    let reason = if is_pinned {
        format!("pinned_provider:{}", desc.provider_id)
    } else if boundary_transition_approved {
        format!(
            "approved_boundary_transition:{}->{}",
            req.policy.data_boundary.as_str(),
            desc.kind.required_boundary().as_str()
        )
    } else {
        format!(
            "policy_matched:{}:{}",
            req.policy.data_boundary.as_str(),
            desc.kind.as_str()
        )
    };

    Ok(SelectionDecision {
        provider_id: desc.provider_id.clone(),
        provider_kind: desc.kind,
        estimated_cost_minor: est_cost,
        used_conservative_upper_bound: used_bound,
        boundary_transition_approved,
        reason,
    })
}

fn validate_capabilities(
    desc: &ProviderDescriptor,
    req: &InferenceRequest,
) -> Result<(), AiRouterError> {
    let total_tokens = req
        .estimated_input_tokens
        .saturating_add(req.max_output_tokens);
    if total_tokens > desc.capabilities.max_context_tokens
        || req.max_output_tokens > desc.capabilities.max_output_tokens
    {
        return Err(AiRouterError::ContextLimitExceeded);
    }
    if req.requires_generation && !desc.capabilities.supports_generation {
        return Err(AiRouterError::CapabilityUnsupported);
    }
    if req.requires_streaming && !desc.capabilities.supports_streaming {
        return Err(AiRouterError::CapabilityUnsupported);
    }
    if req.requires_structured_json && !desc.capabilities.supports_structured_json {
        return Err(AiRouterError::CapabilityUnsupported);
    }
    Ok(())
}

fn host_in_list(host: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// Helper to check whether an endpoint host matches a policy boundary.
pub fn endpoint_matches_boundary(
    endpoint: &ProviderEndpoint,
    boundary: DataBoundaryPolicy,
) -> bool {
    match boundary {
        DataBoundaryPolicy::LocalOnly => endpoint.is_loopback_or_local,
        DataBoundaryPolicy::ExplicitLan => endpoint.is_loopback_or_local || endpoint.is_rfc1918_lan,
        DataBoundaryPolicy::TrustedCompanion => endpoint.is_rfc1918_lan && endpoint.tls_required,
        DataBoundaryPolicy::CloudOptIn => endpoint.tls_required || endpoint.is_loopback_or_local,
    }
}
