// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Trusted Companion-Device Execution (`#250` §5, `rustic-ai-router-v1`).
//!
//! Core guarantees:
//! - Explicit pairing + mutual authentication + explicit capability advertisement + revocation.
//! - On-device-only execution default on the companion (rejects companion forwarding to cloud).
//! - Unique job IDs & finite deadlines; rejects stale, duplicate, revoked, or delayed results.
//! - Failure, timeout, or revocation offers explicit local retry with ZERO silent transfer
//!   to another companion or cloud device.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::receipts::redact_sensitive_text;

use super::contract::UsageReport;
use super::{
    AiRouterError, MAX_COMPANION_DEVICES, MAX_COMPANION_JOBS, MAX_ROUTER_TEXT_LEN, bounded_text,
    validate_ident,
};

/// Pairing lifecycle state for a trusted companion device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompanionPairingState {
    PairedActive,
    Revoked { revoked_tick: u64, reason: String },
}

impl CompanionPairingState {
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::PairedActive)
    }
}

/// Capabilities explicitly advertised by a paired companion device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanionCapabilities {
    pub supported_models: Vec<String>,
    pub max_context_tokens: u32,
    pub supports_streaming: bool,
    /// Companion executes strictly on-device by default (never silently relays to cloud).
    pub on_device_only_default: bool,
}

/// Pairing inputs for registering a trusted companion device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairCompanionParams {
    pub device_id: String,
    pub display_name: String,
    pub pairing_code: String,
    pub device_cert_fingerprint_hex: String,
    pub host_cert_fingerprint_hex: String,
    pub mutual_auth_verified: bool,
    pub capabilities: CompanionCapabilities,
    pub paired_tick: u64,
}

/// Paired companion device state stored in [`CompanionWorkerRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanionDeviceRecord {
    pub device_id: String,
    pub display_name: String,
    pub pairing_code_digest_hex: String,
    pub device_cert_fingerprint_hex: String,
    pub host_cert_fingerprint_hex: String,
    pub mutual_auth_verified: bool,
    pub capabilities: CompanionCapabilities,
    pub state: CompanionPairingState,
    pub paired_tick: u64,
    pub generation: u64,
}

/// Lifecycle state of a dispatched companion job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompanionJobState {
    Dispatched,
    Completed,
    TimedOut,
    Revoked,
    RejectedStale,
    RejectedDuplicate,
    Cancelled,
}

impl CompanionJobState {
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Dispatched)
    }
}

/// One unique companion execution job bound to device generation and deadline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanionJob {
    pub job_id: String,
    pub device_id: String,
    pub device_generation: u64,
    pub mission_id: Option<u64>,
    pub model_id: String,
    pub payload_digest_hex: String,
    pub dispatched_tick: u64,
    pub deadline_tick: u64,
    pub on_device_only_enforced: bool,
    pub state: CompanionJobState,
    pub result_text: Option<String>,
}

/// Incoming result packet submitted by a companion device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanionJobResult {
    pub job_id: String,
    pub device_id: String,
    pub device_generation: u64,
    pub device_cert_fingerprint_hex: String,
    pub received_tick: u64,
    pub executed_on_device_only: bool,
    pub output_text: String,
    pub usage: UsageReport,
}

/// Explicit local-retry offer surfaced on timeout or revocation (zero silent peer transfer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRetryOffer {
    pub failed_job_id: String,
    pub failed_device_id: String,
    pub reason: &'static str,
    pub explicit_local_retry_available: bool,
    /// Structural invariant: ALWAYS `false` — never silently transfers work to another device.
    pub silent_transfer_to_other_device_performed: bool,
}

/// Registry enforcing `#250` §5 trusted companion-device pairing, mutual auth, job fencing,
/// revocation, and explicit local retry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompanionWorkerRegistry {
    pub devices: BTreeMap<String, CompanionDeviceRecord>,
    pub jobs: BTreeMap<String, CompanionJob>,
    pub rejected_results_count: u64,
    pub local_retry_offers: Vec<LocalRetryOffer>,
}

impl CompanionWorkerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly pairs a companion device after mutual authentication and capability check.
    pub fn pair_device(&mut self, params: PairCompanionParams) -> Result<u64, AiRouterError> {
        let device_id = validate_ident(&params.device_id)?;
        if self.devices.len() >= MAX_COMPANION_DEVICES && !self.devices.contains_key(&device_id) {
            return Err(AiRouterError::CapacityExceeded);
        }
        if let Some(existing) = self.devices.get(&device_id)
            && existing.state.is_active()
        {
            return Err(AiRouterError::CompanionAlreadyPaired);
        }
        if !params.mutual_auth_verified
            || params.device_cert_fingerprint_hex.trim().len() < 16
            || params.host_cert_fingerprint_hex.trim().len() < 16
            || params.pairing_code.trim().len() < 6
        {
            return Err(AiRouterError::CompanionMutualAuthFailed);
        }
        if params.capabilities.supported_models.is_empty()
            || params.capabilities.max_context_tokens == 0
        {
            return Err(AiRouterError::CompanionCapabilityUnsupported);
        }
        if !params.capabilities.on_device_only_default {
            return Err(AiRouterError::CompanionNonLocalPolicyBlocked);
        }

        let next_gen = self
            .devices
            .get(&device_id)
            .map_or(1, |d| d.generation.saturating_add(1));
        let pairing_digest = hex_encode_digest(&sha256(params.pairing_code.as_bytes()));
        self.devices.insert(
            device_id.clone(),
            CompanionDeviceRecord {
                device_id,
                display_name: bounded_text(&params.display_name, 64),
                pairing_code_digest_hex: pairing_digest,
                device_cert_fingerprint_hex: bounded_text(&params.device_cert_fingerprint_hex, 64),
                host_cert_fingerprint_hex: bounded_text(&params.host_cert_fingerprint_hex, 64),
                mutual_auth_verified: true,
                capabilities: params.capabilities,
                state: CompanionPairingState::PairedActive,
                paired_tick: params.paired_tick,
                generation: next_gen,
            },
        );
        Ok(next_gen)
    }

    /// Revokes a paired companion immediately, fences its generation, cancels active jobs,
    /// and emits explicit local-retry offers with zero silent transfer to another device.
    pub fn revoke_device(
        &mut self,
        device_id: &str,
        now_tick: u64,
        reason: &str,
    ) -> Result<Vec<LocalRetryOffer>, AiRouterError> {
        let Some(dev) = self.devices.get_mut(device_id) else {
            return Err(AiRouterError::CompanionNotPaired);
        };
        dev.state = CompanionPairingState::Revoked {
            revoked_tick: now_tick,
            reason: bounded_text(&redact_sensitive_text(reason), MAX_ROUTER_TEXT_LEN),
        };
        dev.generation = dev.generation.saturating_add(1);

        let mut offers = Vec::new();
        for job in self.jobs.values_mut() {
            if job.device_id == device_id && !job.state.is_terminal() {
                job.state = CompanionJobState::Revoked;
                let offer = LocalRetryOffer {
                    failed_job_id: job.job_id.clone(),
                    failed_device_id: job.device_id.clone(),
                    reason: "companion_device_revoked",
                    explicit_local_retry_available: true,
                    silent_transfer_to_other_device_performed: false,
                };
                self.local_retry_offers.push(offer.clone());
                offers.push(offer);
            }
        }
        Ok(offers)
    }

    /// Dispatches a unique job to an active paired companion with deadline and on-device default.
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_job(
        &mut self,
        job_id: &str,
        device_id: &str,
        mission_id: Option<u64>,
        model_id: &str,
        payload: &str,
        requested_tokens: u32,
        now_tick: u64,
        deadline_tick: u64,
    ) -> Result<CompanionJob, AiRouterError> {
        let jid = validate_ident(job_id)?;
        if self.jobs.contains_key(&jid) {
            return Err(AiRouterError::CompanionDuplicateJobId);
        }
        if self.jobs.len() >= MAX_COMPANION_JOBS {
            return Err(AiRouterError::CapacityExceeded);
        }
        if deadline_tick <= now_tick {
            return Err(AiRouterError::DeadlineExceeded);
        }
        let Some(dev) = self.devices.get(device_id) else {
            return Err(AiRouterError::CompanionNotPaired);
        };
        if !dev.state.is_active() {
            return Err(AiRouterError::CompanionRevoked);
        }
        if !dev.mutual_auth_verified {
            return Err(AiRouterError::CompanionMutualAuthFailed);
        }
        if !dev.capabilities.on_device_only_default {
            return Err(AiRouterError::CompanionNonLocalPolicyBlocked);
        }
        if requested_tokens > dev.capabilities.max_context_tokens
            || !dev
                .capabilities
                .supported_models
                .iter()
                .any(|m| m == model_id)
        {
            return Err(AiRouterError::CompanionCapabilityUnsupported);
        }

        let job = CompanionJob {
            job_id: jid.clone(),
            device_id: dev.device_id.clone(),
            device_generation: dev.generation,
            mission_id,
            model_id: String::from(model_id),
            payload_digest_hex: hex_encode_digest(&sha256(payload.as_bytes())),
            dispatched_tick: now_tick,
            deadline_tick,
            on_device_only_enforced: true,
            state: CompanionJobState::Dispatched,
            result_text: None,
        };
        self.jobs.insert(jid, job.clone());
        Ok(job)
    }

    /// Validates and accepts a companion job result; strictly rejects stale, duplicate,
    /// revoked, delayed, non-local, or unauthenticated results.
    pub fn submit_result(&mut self, result: CompanionJobResult) -> Result<(), AiRouterError> {
        let Some(job) = self.jobs.get_mut(&result.job_id) else {
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionJobNotFound);
        };
        if job.state == CompanionJobState::Completed {
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionDuplicateJobId);
        }
        if job.state == CompanionJobState::Revoked {
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionRevoked);
        }
        if job.state.is_terminal() {
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionStaleOrDelayedResult);
        }

        let Some(dev) = self.devices.get(&result.device_id) else {
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionNotPaired);
        };
        if job.device_id != result.device_id
            || dev.device_cert_fingerprint_hex != result.device_cert_fingerprint_hex
        {
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionMutualAuthFailed);
        }
        if !dev.state.is_active() || result.device_generation != dev.generation {
            job.state = CompanionJobState::Revoked;
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionRevoked);
        }
        if result.device_generation != job.device_generation {
            job.state = CompanionJobState::RejectedStale;
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionStaleOrDelayedResult);
        }
        if result.received_tick > job.deadline_tick {
            job.state = CompanionJobState::TimedOut;
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            self.local_retry_offers.push(LocalRetryOffer {
                failed_job_id: job.job_id.clone(),
                failed_device_id: job.device_id.clone(),
                reason: "companion_result_delayed_past_deadline",
                explicit_local_retry_available: true,
                silent_transfer_to_other_device_performed: false,
            });
            return Err(AiRouterError::CompanionStaleOrDelayedResult);
        }
        if job.on_device_only_enforced && !result.executed_on_device_only {
            job.state = CompanionJobState::RejectedStale;
            self.rejected_results_count = self.rejected_results_count.saturating_add(1);
            return Err(AiRouterError::CompanionNonLocalPolicyBlocked);
        }

        job.state = CompanionJobState::Completed;
        job.result_text = Some(result.output_text);
        Ok(())
    }

    /// Expires overdue companion jobs and offers explicit local retry with zero silent transfer.
    pub fn reconcile_timeouts(&mut self, now_tick: u64) -> Vec<LocalRetryOffer> {
        let mut offers = Vec::new();
        for job in self.jobs.values_mut() {
            if job.state == CompanionJobState::Dispatched && now_tick > job.deadline_tick {
                job.state = CompanionJobState::TimedOut;
                let offer = LocalRetryOffer {
                    failed_job_id: job.job_id.clone(),
                    failed_device_id: job.device_id.clone(),
                    reason: "companion_deadline_exceeded",
                    explicit_local_retry_available: true,
                    silent_transfer_to_other_device_performed: false,
                };
                self.local_retry_offers.push(offer.clone());
                offers.push(offer);
            }
        }
        offers
    }

    /// Cancels all in-flight jobs owned by `mission_id` (used by task-graph cascade stop).
    pub fn cancel_mission_jobs(&mut self, mission_id: u64) -> Vec<String> {
        let mut cancelled = Vec::new();
        for job in self.jobs.values_mut() {
            if job.mission_id == Some(mission_id) && !job.state.is_terminal() {
                job.state = CompanionJobState::Cancelled;
                cancelled.push(job.job_id.clone());
            }
        }
        cancelled
    }

    /// Structural guard: silent job transfer to another device is ALWAYS forbidden.
    pub fn attempt_silent_transfer_to_other_device(
        &self,
        _job_id: &str,
        _other_device_id: &str,
    ) -> Result<(), AiRouterError> {
        Err(AiRouterError::CompanionSilentTransferForbidden)
    }
}
