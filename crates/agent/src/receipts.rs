// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Proof Receipts (`#308`): versioned verifiable execution records,
//! strict separation between model statements and destination observations, deterministic
//! verifiers, idempotent operation reconciliation, compensation tracking, and secret redaction.
//!
//! Strictly in-memory (`ADR-0005`: zero writes into `RusticFS` metadata sectors) with
//! zero third-party dependencies.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use crate::receipt_render::{
    export_redacted_receipts, redact_receipt, redact_sensitive_text, render_receipt_summary,
};

/// Stable schema identifier for every serialized or exported [`ProofReceipt`].
pub const RECEIPT_SCHEMA_VERSION: &str = "rustic-receipt-v1";
/// Maximum receipts retained in a bounded in-memory [`ReceiptLedger`].
pub const MAX_RETAINED_RECEIPTS: usize = 256;
/// Maximum skipped step records retained in a bounded in-memory [`ReceiptLedger`].
pub const MAX_SKIPPED_STEPS: usize = 128;
/// Maximum UTF-8 bytes retained in a sanitized receipt detail string.
pub const MAX_RECEIPT_TEXT_LEN: usize = 512;

/// Lifecycle state of a [`ProofReceipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReceiptState {
    Pending,
    Running,
    ExecutedUnverified,
    Verified,
    Failed,
    PartiallyCompleted,
    Unknown,
    Reverted,
}

impl ReceiptState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::ExecutedUnverified => "executed_unverified",
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::PartiallyCompleted => "partially_completed",
            Self::Unknown => "unknown",
            Self::Reverted => "reverted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "executed_unverified" => Some(Self::ExecutedUnverified),
            "verified" => Some(Self::Verified),
            "failed" => Some(Self::Failed),
            "partially_completed" => Some(Self::PartiallyCompleted),
            "unknown" => Some(Self::Unknown),
            "reverted" => Some(Self::Reverted),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Verified
                | Self::Failed
                | Self::PartiallyCompleted
                | Self::Unknown
                | Self::Reverted
        )
    }
}

/// Independent method used to verify whether an expected effect actually occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerificationMethod {
    FileChange,
    BuildExitStatus,
    TestResult,
    DestinationStatusEndpoint,
    NoStatusEndpoint,
    ManualConfirmation,
    Compensation,
}

impl VerificationMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileChange => "file_change",
            Self::BuildExitStatus => "build_exit_status",
            Self::TestResult => "test_result",
            Self::DestinationStatusEndpoint => "destination_status_endpoint",
            Self::NoStatusEndpoint => "no_status_endpoint",
            Self::ManualConfirmation => "manual_confirmation",
            Self::Compensation => "compensation",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "file_change" => Some(Self::FileChange),
            "build_exit_status" => Some(Self::BuildExitStatus),
            "test_result" => Some(Self::TestResult),
            "destination_status_endpoint" => Some(Self::DestinationStatusEndpoint),
            "no_status_endpoint" => Some(Self::NoStatusEndpoint),
            "manual_confirmation" => Some(Self::ManualConfirmation),
            "compensation" => Some(Self::Compensation),
            _ => None,
        }
    }
}

/// Authoritative evidence observed directly from the target service or deterministic verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DestinationObservation {
    pub service_name: String,
    pub observed_state: String,
    pub observed_revision: Option<String>,
    pub status_code: Option<i32>,
    pub detail: String,
}

impl DestinationObservation {
    fn new(
        service: &str,
        state: &str,
        rev: Option<String>,
        status_code: Option<i32>,
        detail: String,
    ) -> Self {
        Self {
            service_name: clean_single_line(service),
            observed_state: String::from(state),
            observed_revision: rev.map(|r| clean_single_line(&r)),
            status_code,
            detail: clean_single_line(&detail),
        }
    }
}

/// Record of an intentionally skipped step, kept strictly distinct from executed [`ProofReceipt`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedStepRecord {
    pub step_id: String,
    pub reason: String,
    pub tick: u64,
}

/// Errors returned by proof-receipt lifecycle, retry, and compensation checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    InvalidOperationId,
    InvalidField,
    ReceiptNotFound,
    DuplicateOperationId,
    RetryBlockedRequiresHumanConfirmation,
    AlreadyReverted,
    CompensationRequiresEffect,
}

impl ReceiptError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidOperationId => "invalid_operation_id",
            Self::InvalidField => "invalid_receipt_field",
            Self::ReceiptNotFound => "receipt_not_found",
            Self::DuplicateOperationId => "duplicate_operation_id",
            Self::RetryBlockedRequiresHumanConfirmation => {
                "retry_blocked_human_confirmation_required"
            }
            Self::AlreadyReverted => "receipt_already_reverted",
            Self::CompensationRequiresEffect => "compensation_requires_completed_effect",
        }
    }
}

/// Parameters required to construct a new [`ProofReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProofReceiptParams {
    pub operation_id: String,
    pub mission_id: Option<u64>,
    pub step_id: String,
    pub attempt: u32,
    pub actor: String,
    pub authorized_target: String,
    pub input_revision: String,
    pub started_tick: u64,
    pub expected_effect: String,
    pub verification_method: VerificationMethod,
}

/// Versioned execution proof receipt (`rustic-receipt-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofReceipt {
    pub schema_version: String,
    pub receipt_id: u64,
    pub operation_id: String,
    pub mission_id: Option<u64>,
    pub step_id: String,
    pub attempt: u32,
    pub actor: String,
    pub authorized_target: String,
    pub input_revision: String,
    pub started_tick: u64,
    pub completed_tick: Option<u64>,
    pub expected_effect: String,
    pub verification_method: VerificationMethod,
    pub state: ReceiptState,
    /// Untrusted natural-language claim from a model/agent; NEVER proves completion on its own.
    pub model_statement: Option<String>,
    /// Authoritative evidence observed from the destination service or deterministic verifier.
    pub destination_observation: Option<DestinationObservation>,
    /// Preserved original outcome when a compensating action later marks this receipt `Reverted`.
    pub original_outcome: Option<ReceiptState>,
    /// Receipt ID of the compensating action that reverted this effect, if any.
    pub compensation_receipt_id: Option<u64>,
    /// True when a subsequent target/tested revision change superseded this receipt's evidence.
    pub historical_stale: bool,
    /// True when ambiguous/unknown state pauses downstream dependent steps.
    pub dependent_work_paused: bool,
    /// True when automatic retry is forbidden until a human confirms retry safety.
    pub requires_human_confirmation_before_retry: bool,
}

impl ProofReceipt {
    /// Creates a new `Pending` proof receipt with validated non-empty identity fields.
    pub fn new(receipt_id: u64, params: NewProofReceiptParams) -> Result<Self, ReceiptError> {
        let operation_id = clean_single_line(&params.operation_id);
        if operation_id.is_empty() {
            return Err(ReceiptError::InvalidOperationId);
        }
        let step_id = clean_single_line(&params.step_id);
        let actor = clean_single_line(&params.actor);
        let authorized_target = clean_single_line(&params.authorized_target);
        let input_revision = clean_single_line(&params.input_revision);
        let expected_effect = clean_single_line(&params.expected_effect);
        if step_id.is_empty()
            || actor.is_empty()
            || authorized_target.is_empty()
            || expected_effect.is_empty()
        {
            return Err(ReceiptError::InvalidField);
        }
        Ok(Self {
            schema_version: String::from(RECEIPT_SCHEMA_VERSION),
            receipt_id,
            operation_id,
            mission_id: params.mission_id.filter(|&id| id > 0),
            step_id,
            attempt: params.attempt.max(1),
            actor,
            authorized_target,
            input_revision,
            started_tick: params.started_tick,
            completed_tick: None,
            expected_effect,
            verification_method: params.verification_method,
            state: ReceiptState::Pending,
            model_statement: None,
            destination_observation: None,
            original_outcome: None,
            compensation_receipt_id: None,
            historical_stale: false,
            dependent_work_paused: false,
            requires_human_confirmation_before_retry: false,
        })
    }

    pub fn mark_running(&mut self) {
        self.state = ReceiptState::Running;
    }

    /// Records an untrusted model statement WITHOUT changing `state` or `destination_observation`.
    pub fn set_model_statement(&mut self, statement: &str) {
        self.model_statement = Some(clean_single_line(statement));
    }

    /// Records request acceptance explicitly stopping at `ExecutedUnverified`.
    pub fn mark_executed_unverified(&mut self, obs: Option<DestinationObservation>, tick: u64) {
        self.state = ReceiptState::ExecutedUnverified;
        self.completed_tick = Some(tick);
        if let Some(o) = obs {
            self.destination_observation = Some(o);
        }
    }

    pub fn mark_verified(&mut self, obs: DestinationObservation, tick: u64) {
        self.state = ReceiptState::Verified;
        self.completed_tick = Some(tick);
        self.destination_observation = Some(obs);
        self.dependent_work_paused = false;
        self.requires_human_confirmation_before_retry = false;
    }

    pub fn mark_failed(&mut self, obs: DestinationObservation, tick: u64) {
        self.state = ReceiptState::Failed;
        self.completed_tick = Some(tick);
        self.destination_observation = Some(obs);
    }

    pub fn mark_partially_completed(&mut self, obs: DestinationObservation, tick: u64) {
        self.state = ReceiptState::PartiallyCompleted;
        self.completed_tick = Some(tick);
        self.destination_observation = Some(obs);
    }

    /// Transitions to `Unknown`, pausing dependent work and blocking unsafe automatic retry.
    pub fn mark_unknown(&mut self, obs: Option<DestinationObservation>, tick: u64) {
        self.state = ReceiptState::Unknown;
        self.completed_tick = Some(tick);
        if let Some(o) = obs {
            self.destination_observation = Some(o);
        }
        self.dependent_work_paused = true;
        self.requires_human_confirmation_before_retry = true;
    }

    pub const fn can_auto_retry(&self) -> bool {
        !self.requires_human_confirmation_before_retry
            && !matches!(
                self.state,
                ReceiptState::Unknown | ReceiptState::Verified | ReceiptState::Reverted
            )
    }

    pub fn prepare_retry(&self, human_confirmed: bool) -> Result<u32, ReceiptError> {
        if (self.requires_human_confirmation_before_retry || self.state == ReceiptState::Unknown)
            && !human_confirmed
        {
            return Err(ReceiptError::RetryBlockedRequiresHumanConfirmation);
        }
        Ok(self.attempt.saturating_add(1))
    }

    /// Marks this receipt `Reverted` while preserving `original_outcome` intact.
    pub fn record_compensation(
        &mut self,
        compensation_receipt_id: u64,
        tick: u64,
    ) -> Result<(), ReceiptError> {
        if self.state == ReceiptState::Reverted {
            return Err(ReceiptError::AlreadyReverted);
        }
        if matches!(self.state, ReceiptState::Pending | ReceiptState::Running) {
            return Err(ReceiptError::CompensationRequiresEffect);
        }
        if self.original_outcome.is_none() {
            self.original_outcome = Some(self.state);
        }
        self.state = ReceiptState::Reverted;
        self.compensation_receipt_id = Some(compensation_receipt_id);
        self.completed_tick = Some(tick);
        Ok(())
    }

    /// Marks earlier receipt `historical_stale = true` while keeping `state` and `input_revision`.
    pub fn mark_stale_if_revision_changed(&mut self, new_revision: &str) -> bool {
        let tested_rev = self
            .destination_observation
            .as_ref()
            .and_then(|obs| obs.observed_revision.as_deref())
            .unwrap_or(self.input_revision.as_str());
        if tested_rev != new_revision || self.input_revision != new_revision {
            self.historical_stale = true;
            return true;
        }
        false
    }
}

/// Deterministic verifier input (a): independent file-change revision observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileChangeCheck {
    pub service_name: String,
    pub expected_revision: String,
    pub observed_revision: Option<String>,
    pub request_accepted: bool,
    pub detail: String,
}

/// Verifier (a): checks observed revision against expected target revision.
pub fn verify_file_change(
    receipt: &mut ProofReceipt,
    check: &FileChangeCheck,
    tick: u64,
) -> ReceiptState {
    receipt.verification_method = VerificationMethod::FileChange;
    let svc = &check.service_name;
    match check.observed_revision.as_deref() {
        Some(obs) if obs == check.expected_revision => receipt.mark_verified(
            DestinationObservation::new(
                svc,
                "revision_matched",
                Some(String::from(obs)),
                Some(0),
                check.detail.clone(),
            ),
            tick,
        ),
        Some(obs) => receipt.mark_failed(
            DestinationObservation::new(
                svc,
                "revision_mismatch",
                Some(String::from(obs)),
                Some(1),
                format!("expected {} observed {}", check.expected_revision, obs),
            ),
            tick,
        ),
        None if check.request_accepted => receipt.mark_executed_unverified(
            Some(DestinationObservation::new(
                svc,
                "request_accepted_unverified",
                None,
                Some(202),
                check.detail.clone(),
            )),
            tick,
        ),
        None => receipt.mark_failed(
            DestinationObservation::new(
                svc,
                "file_not_observed",
                None,
                Some(404),
                check.detail.clone(),
            ),
            tick,
        ),
    }
    receipt.state
}

/// Deterministic verifier input (b): independent build exit status and artifact check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildExitCheck {
    pub service_name: String,
    pub exit_code: Option<i32>,
    pub artifact_observed: bool,
    pub artifact_revision: Option<String>,
    pub request_accepted: bool,
    pub detail: String,
}

/// Verifier (b): evaluates actual build exit code and artifact presence.
pub fn verify_build_exit_status(
    receipt: &mut ProofReceipt,
    check: &BuildExitCheck,
    tick: u64,
) -> ReceiptState {
    receipt.verification_method = VerificationMethod::BuildExitStatus;
    let svc = &check.service_name;
    let rev = check.artifact_revision.clone();
    match check.exit_code {
        Some(0) if check.artifact_observed => receipt.mark_verified(
            DestinationObservation::new(svc, "build_succeeded", rev, Some(0), check.detail.clone()),
            tick,
        ),
        Some(0) => receipt.mark_partially_completed(
            DestinationObservation::new(
                svc,
                "build_exit_zero_artifact_missing",
                rev,
                Some(0),
                check.detail.clone(),
            ),
            tick,
        ),
        Some(code) => receipt.mark_failed(
            DestinationObservation::new(svc, "build_failed", rev, Some(code), check.detail.clone()),
            tick,
        ),
        None if check.request_accepted => receipt.mark_executed_unverified(
            Some(DestinationObservation::new(
                svc,
                "build_queued_unverified",
                None,
                Some(202),
                check.detail.clone(),
            )),
            tick,
        ),
        None => receipt.mark_unknown(
            Some(DestinationObservation::new(
                svc,
                "build_status_missing",
                None,
                None,
                check.detail.clone(),
            )),
            tick,
        ),
    }
    receipt.state
}

/// Deterministic verifier input (c): structured test execution summary bound to `tested_revision`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResultCheck {
    pub service_name: String,
    pub tested_revision: String,
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
    pub request_accepted: bool,
    pub observed_run: bool,
}

/// Verifier (c): verifies test results (`passed`, `failed`, `skipped`, `tested_revision`).
pub fn verify_test_result(
    receipt: &mut ProofReceipt,
    check: &TestResultCheck,
    tick: u64,
) -> ReceiptState {
    receipt.verification_method = VerificationMethod::TestResult;
    let svc = &check.service_name;
    let rev = clean_single_line(&check.tested_revision);
    let summary = format!(
        "passed={} failed={} skipped={} rev={rev}",
        check.passed, check.failed, check.skipped
    );
    if !check.observed_run {
        if check.request_accepted {
            receipt.mark_executed_unverified(
                Some(DestinationObservation::new(
                    svc,
                    "test_run_accepted_unverified",
                    None,
                    Some(202),
                    summary,
                )),
                tick,
            );
        } else {
            receipt.mark_failed(
                DestinationObservation::new(svc, "test_run_not_observed", None, Some(1), summary),
                tick,
            );
        }
        return receipt.state;
    }

    if check.failed > 0 {
        receipt.mark_failed(
            DestinationObservation::new(svc, "tests_failed", Some(rev), Some(1), summary),
            tick,
        );
    } else if check.passed > 0 && check.skipped == 0 {
        receipt.mark_verified(
            DestinationObservation::new(svc, "tests_passed", Some(rev), Some(0), summary),
            tick,
        );
    } else if check.passed > 0 {
        receipt.mark_partially_completed(
            DestinationObservation::new(
                svc,
                "tests_passed_with_skips",
                Some(rev),
                Some(0),
                summary,
            ),
            tick,
        );
    } else {
        receipt.mark_executed_unverified(
            Some(DestinationObservation::new(
                svc,
                "no_tests_executed",
                Some(rev),
                Some(0),
                summary,
            )),
            tick,
        );
    }
    receipt.state
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedDeploy {
    target_revision: String,
    deployed_tick: u64,
    status_code: i32,
}

/// Deterministic verifier (d): simulated deployment target with optional status endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MockDeployTarget {
    pub service_name: String,
    pub has_status_endpoint: bool,
    pub dispatch_count: u64,
    deployed_ops: BTreeMap<String, RecordedDeploy>,
}

impl MockDeployTarget {
    pub fn new(service_name: impl Into<String>, has_status_endpoint: bool) -> Self {
        Self {
            service_name: clean_single_line(&service_name.into()),
            has_status_endpoint,
            dispatch_count: 0,
            deployed_ops: BTreeMap::new(),
        }
    }

    /// Executes a deployment once (`dispatch_count += 1`) while dropping the transport response.
    pub fn execute_with_dropped_response(
        &mut self,
        receipt: &mut ProofReceipt,
        target_revision: &str,
        tick: u64,
    ) -> ReceiptState {
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        self.deployed_ops.insert(
            receipt.operation_id.clone(),
            RecordedDeploy {
                target_revision: clean_single_line(target_revision),
                deployed_tick: tick,
                status_code: 200,
            },
        );
        if self.has_status_endpoint {
            receipt.verification_method = VerificationMethod::DestinationStatusEndpoint;
            receipt.mark_executed_unverified(
                Some(DestinationObservation::new(
                    &self.service_name,
                    "response_dropped_reconcile_required",
                    None,
                    None,
                    format!(
                        "response dropped for op={}; reconcile via status endpoint",
                        receipt.operation_id
                    ),
                )),
                tick,
            );
        } else {
            receipt.verification_method = VerificationMethod::NoStatusEndpoint;
            receipt.mark_unknown(
                Some(DestinationObservation::new(
                    &self.service_name,
                    "ambiguous_no_status_endpoint",
                    None,
                    None,
                    format!(
                        "ambiguous dropped response for op={} with no status endpoint",
                        receipt.operation_id
                    ),
                )),
                tick,
            );
        }
        receipt.state
    }

    /// Reconciles `operation_id` read-only (`&self`), guaranteeing zero duplicate deployment.
    pub fn reconcile_by_operation_id(
        &self,
        receipt: &mut ProofReceipt,
        tick: u64,
    ) -> Result<ReceiptState, ReceiptError> {
        if receipt.operation_id.is_empty() {
            return Err(ReceiptError::InvalidOperationId);
        }
        if !self.has_status_endpoint {
            receipt.verification_method = VerificationMethod::NoStatusEndpoint;
            receipt.mark_unknown(
                Some(DestinationObservation::new(
                    &self.service_name,
                    "no_status_endpoint_for_reconcile",
                    None,
                    None,
                    format!("no status endpoint for op={}", receipt.operation_id),
                )),
                tick,
            );
            return Ok(receipt.state);
        }
        receipt.verification_method = VerificationMethod::DestinationStatusEndpoint;
        if let Some(rec) = self.deployed_ops.get(&receipt.operation_id) {
            receipt.mark_verified(
                DestinationObservation::new(
                    &self.service_name,
                    "deployed_confirmed_via_status_endpoint",
                    Some(rec.target_revision.clone()),
                    Some(rec.status_code),
                    format!(
                        "reconciled op={} deployed_tick={} without duplicate dispatch",
                        receipt.operation_id, rec.deployed_tick
                    ),
                ),
                tick,
            );
        } else {
            receipt.mark_failed(
                DestinationObservation::new(
                    &self.service_name,
                    "operation_not_found_at_destination",
                    None,
                    Some(404),
                    format!("op={} not found at status endpoint", receipt.operation_id),
                ),
                tick,
            );
        }
        Ok(receipt.state)
    }
}

/// Bounded in-memory ledger of [`ProofReceipt`]s and separate [`SkippedStepRecord`]s.
#[derive(Clone, Debug, Default)]
pub struct ReceiptLedger {
    next_receipt_id: u64,
    receipts: Vec<ProofReceipt>,
    skipped: Vec<SkippedStepRecord>,
}

impl ReceiptLedger {
    pub const fn new() -> Self {
        Self {
            next_receipt_id: 1,
            receipts: Vec::new(),
            skipped: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.receipts.clear();
        self.skipped.clear();
    }

    pub fn receipts(&self) -> &[ProofReceipt] {
        &self.receipts
    }

    pub fn skipped_steps(&self) -> &[SkippedStepRecord] {
        &self.skipped
    }

    pub fn get(&self, receipt_id: u64) -> Option<&ProofReceipt> {
        self.receipts.iter().find(|r| r.receipt_id == receipt_id)
    }

    pub fn get_mut(&mut self, receipt_id: u64) -> Option<&mut ProofReceipt> {
        self.receipts
            .iter_mut()
            .find(|r| r.receipt_id == receipt_id)
    }

    pub fn find_by_operation_id(&self, operation_id: &str) -> Option<&ProofReceipt> {
        self.receipts
            .iter()
            .rev()
            .find(|r| r.operation_id == operation_id)
    }

    pub fn find_by_operation_id_mut(&mut self, operation_id: &str) -> Option<&mut ProofReceipt> {
        self.receipts
            .iter_mut()
            .rev()
            .find(|r| r.operation_id == operation_id)
    }

    pub fn create_receipt(
        &mut self,
        params: NewProofReceiptParams,
    ) -> Result<&mut ProofReceipt, ReceiptError> {
        let id = self.next_receipt_id.max(1);
        let receipt = ProofReceipt::new(id, params)?;
        self.next_receipt_id = id.saturating_add(1).max(1);
        if self.receipts.len() >= MAX_RETAINED_RECEIPTS {
            self.receipts.remove(0);
        }
        self.receipts.push(receipt);
        Ok(self.receipts.last_mut().expect("pushed"))
    }

    pub fn record_skipped_step(
        &mut self,
        step_id: &str,
        reason: &str,
        tick: u64,
    ) -> Result<&SkippedStepRecord, ReceiptError> {
        let clean_step = clean_single_line(step_id);
        let clean_reason = clean_single_line(reason);
        if clean_step.is_empty() || clean_reason.is_empty() {
            return Err(ReceiptError::InvalidField);
        }
        if self.skipped.len() >= MAX_SKIPPED_STEPS {
            self.skipped.remove(0);
        }
        self.skipped.push(SkippedStepRecord {
            step_id: clean_step,
            reason: clean_reason,
            tick,
        });
        Ok(self.skipped.last().expect("pushed"))
    }

    /// Records a compensating receipt and marks `original_receipt_id` `Reverted` while
    /// preserving `original_outcome` intact.
    pub fn compensate(
        &mut self,
        original_receipt_id: u64,
        comp_operation_id: &str,
        actor: &str,
        detail: &str,
        tick: u64,
    ) -> Result<u64, ReceiptError> {
        let orig = self
            .get(original_receipt_id)
            .ok_or(ReceiptError::ReceiptNotFound)?
            .clone();
        if orig.state == ReceiptState::Reverted {
            return Err(ReceiptError::AlreadyReverted);
        }
        if matches!(orig.state, ReceiptState::Pending | ReceiptState::Running) {
            return Err(ReceiptError::CompensationRequiresEffect);
        }
        let comp = self.create_receipt(NewProofReceiptParams {
            operation_id: String::from(comp_operation_id),
            mission_id: orig.mission_id,
            step_id: format!("compensate:{}", orig.step_id),
            attempt: 1,
            actor: String::from(actor),
            authorized_target: orig.authorized_target.clone(),
            input_revision: orig.input_revision.clone(),
            started_tick: tick,
            expected_effect: format!("revert receipt #{}", orig.receipt_id),
            verification_method: VerificationMethod::Compensation,
        })?;
        comp.mark_verified(
            DestinationObservation::new(
                "compensation",
                "reverted",
                Some(orig.input_revision.clone()),
                Some(0),
                String::from(detail),
            ),
            tick,
        );
        let comp_id = comp.receipt_id;
        if let Some(target_rec) = self.get_mut(original_receipt_id) {
            target_rec.record_compensation(comp_id, tick)?;
        }
        Ok(comp_id)
    }

    /// Marks earlier receipts for `authorized_target` `historical_stale = true` on revision change.
    pub fn mark_stale_for_target(&mut self, authorized_target: &str, new_revision: &str) -> usize {
        let mut count = 0usize;
        for rec in &mut self.receipts {
            if rec.authorized_target == authorized_target
                && rec.mark_stale_if_revision_changed(new_revision)
            {
                count += 1;
            }
        }
        count
    }
}

fn clean_single_line(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_RECEIPT_TEXT_LEN)
        .collect()
}
