// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Persistent Intent (`#352`) and Predicate-Verified Continuation (`#312`).
//!
//! Architectural invariants:
//! - **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** No live capability grants or
//!   coarse permission tiers are ever persisted inside [`IntentRecord`]. Reboot recovery always
//!   restores active intents into [`IntentState::Suspended`] with `revived_grants == 0`,
//!   requiring explicit live re-authorization before dispatch resumes.
//! - **`ADR-0005` (Clean Storage Separation):** Strictly `#![no_std]` in-memory state machine
//!   with deterministic zero-serde text codec (`rustic-intent-v1`); zero direct writes into
//!   `RusticFS` metadata sectors.
//! - **`ADR-0007` (Non-AI Offline & Wait Isolation):** Manual workflows run 100% offline, and
//!   [`WaitCheckpoint`] explicitly releases inference resources so `model_calls_during_wait`
//!   remains strictly `0` while waiting.

mod codec;
mod continuation;
mod recovery;
mod store;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_rbus::{is_valid_service_name, normalize_workspace_path};

pub use codec::{parse_intent_store, recover_store_from_text, serialize_intent_store};
pub use continuation::{
    EventEvaluation, IncomingEvent, NewWaitCheckpointParams, ResumePolicy, WaitCheckpoint,
    WaitEventKind, WaitPredicate, compute_next_backoff_ticks, independent_step_allowed,
};
pub use store::{
    CancelIntentOutcome, CreateIntentOutcome, HandoffOutcome, IntentRecoveryReport, IntentStore,
    PauseIntentOutcome, ResumeIntentOutcome,
};

/// Stable schema identifier for serialized and exported persistent intents.
pub const INTENT_SCHEMA_VERSION: &str = "rustic-intent-v1";
/// Maximum intents retained in a bounded in-memory [`IntentStore`].
pub const MAX_RETAINED_INTENTS: usize = 128;
/// Maximum UTF-8 bytes retained in a single sanitized intent text field.
pub const MAX_INTENT_TEXT_LEN: usize = 512;
/// Default finite intent time limit (1 hour in ms).
pub const DEFAULT_INTENT_TIME_LIMIT_MS: u64 = 3_600_000;
/// Maximum finite intent time limit (30 days in ms).
pub const MAX_INTENT_TIME_LIMIT_MS: u64 = 30 * 86_400_000;
/// Default retry cap for an intent or wait checkpoint.
pub const DEFAULT_INTENT_RETRY_LIMIT: u32 = 3;
/// Maximum scope references attached to a single intent.
pub const MAX_SCOPES_PER_INTENT: usize = 32;
/// Maximum success checks attached to a single intent.
pub const MAX_SUCCESS_CHECKS: usize = 32;
/// Maximum linked missions tracked on a single intent.
pub const MAX_LINKED_MISSIONS: usize = 64;
/// Maximum execution attempts tracked on a single intent.
pub const MAX_ATTEMPTS_PER_INTENT: usize = 64;
/// Maximum blockers recorded on a single intent.
pub const MAX_BLOCKERS_PER_INTENT: usize = 32;
/// Maximum consumed event IDs retained per checkpoint for idempotency.
pub const MAX_CONSUMED_EVENT_IDS: usize = 128;
/// Maximum idempotency records cached in [`IntentStore`].
pub const MAX_INTENT_IDEMPOTENCY_KEYS: usize = 256;
/// Upper bound on backoff interval ticks between noisy wait wakeups.
pub const MAX_BACKOFF_TICKS: u64 = 60_000;
/// Hard ceiling on idle wakeups accepted on a single checkpoint before failing closed.
pub const MAX_IDLE_WAKEUPS: u64 = 1_024;

/// Stable non-zero identifier for a persistent user/agent goal across missions and reboots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IntentId(pub u64);

impl IntentId {
    /// Constructs a validated non-zero [`IntentId`].
    pub const fn new(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Returns the underlying non-zero numeric ID.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for IntentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// All 8 legal lifecycle states for a persistent [`IntentRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntentState {
    Planned,
    Running,
    Waiting,
    Suspended,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

impl IntentState {
    /// Stable lowercase wire/CLI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Suspended => "suspended",
            Self::Verifying => "verifying",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a wire/CLI intent state token.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "planned" => Some(Self::Planned),
            "running" => Some(Self::Running),
            "waiting" => Some(Self::Waiting),
            "suspended" => Some(Self::Suspended),
            "verifying" => Some(Self::Verifying),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// Returns `true` for terminal states (`Completed`, `Failed`, `Cancelled`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Returns `true` when work or wait monitoring is actively in flight.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Running | Self::Waiting | Self::Verifying)
    }

    /// Strict state-machine transition table for the 8 legal [`IntentState`]s.
    ///
    /// Note that transitioning to [`IntentState::Completed`] additionally requires at least one
    /// verified matching receipt ID, enforced by [`IntentStore`].
    pub const fn can_transition(self, next: Self) -> bool {
        match (self, next) {
            (
                Self::Planned,
                Self::Running | Self::Waiting | Self::Suspended | Self::Cancelled | Self::Failed,
            ) => true,
            (
                Self::Running,
                Self::Waiting
                | Self::Suspended
                | Self::Verifying
                | Self::Completed
                | Self::Failed
                | Self::Cancelled,
            ) => true,
            (
                Self::Waiting,
                Self::Running | Self::Suspended | Self::Verifying | Self::Failed | Self::Cancelled,
            ) => true,
            (Self::Suspended, Self::Running | Self::Cancelled | Self::Failed) => true,
            (
                Self::Verifying,
                Self::Completed
                | Self::Running
                | Self::Waiting
                | Self::Suspended
                | Self::Failed
                | Self::Cancelled,
            ) => true,
            (Self::Completed | Self::Failed | Self::Cancelled, _) => false,
            _ => false,
        }
    }
}

/// Lifecycle state of a single worker execution attempt linked to an [`IntentRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptState {
    Active,
    Paused,
    HandedOff,
    Interrupted,
    Completed,
    Failed,
    Cancelled,
}

impl AttemptState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::HandedOff => "handed_off",
            Self::Interrupted => "interrupted",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Some(Self::Active),
            "paused" => Some(Self::Paused),
            "handed_off" => Some(Self::HandedOff),
            "interrupted" => Some(Self::Interrupted),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Finite time, spend, and retry bounds on a persistent intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntentLimits {
    pub time_limit_ms: u64,
    pub spend_ceiling_minor: u64,
    pub spent_minor: u64,
    pub retry_limit: u32,
}

impl Default for IntentLimits {
    fn default() -> Self {
        Self {
            time_limit_ms: DEFAULT_INTENT_TIME_LIMIT_MS,
            spend_ceiling_minor: 0,
            spent_minor: 0,
            retry_limit: DEFAULT_INTENT_RETRY_LIMIT,
        }
    }
}

impl IntentLimits {
    /// Returns `true` when cumulative recorded spend stays within the ceiling (0 = unset).
    pub const fn within_budget(&self) -> bool {
        self.spend_ceiling_minor == 0 || self.spent_minor <= self.spend_ceiling_minor
    }
}

/// One worker execution attempt attached to a persistent [`IntentRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentAttempt {
    pub attempt_id: u64,
    pub worker_actor: String,
    pub mission_id: Option<u64>,
    pub state: AttemptState,
    pub failure_reason: Option<String>,
    pub owned_pids: Vec<u64>,
    pub shared_service_leases: Vec<u64>,
    pub boot_generation: u64,
    pub started_tick: u64,
    pub ended_tick: Option<u64>,
}

/// Isolated lease on a shared service owned by a single `(intent_id, attempt_id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceLease {
    pub lease_id: u64,
    pub intent_id: IntentId,
    pub attempt_id: u64,
    pub service_name: String,
    pub charge_minor: u64,
    pub released: bool,
    pub release_count: u32,
    pub acquired_tick: u64,
    pub released_tick: Option<u64>,
}

/// Marker persisted if a crash/reboot interrupts an in-flight state transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTransition {
    pub from: IntentState,
    pub to: IntentState,
    pub reason: String,
    pub started_tick: u64,
}

/// Persistent goal identity that outlives individual missions, workers, and reboots.
///
/// Structurally carries ZERO live capability grants (`ADR-0002`) and ZERO secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentRecord {
    pub schema_version: String,
    pub id: IntentId,
    pub owner: String,
    pub objective: String,
    pub scope_references: Vec<String>,
    pub limits: IntentLimits,
    pub success_checks: Vec<String>,
    pub state: IntentState,
    pub linked_mission_ids: Vec<u64>,
    pub linked_attempts: Vec<IntentAttempt>,
    pub blockers: Vec<String>,
    pub verified_receipt_ids: Vec<u64>,
    pub completed_steps: Vec<String>,
    pub pinned_revision: Option<String>,
    pub active_checkpoint: Option<WaitCheckpoint>,
    pub pending_transition: Option<PendingTransition>,
    pub state_version: u64,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub last_wake_explanation: Option<String>,
}

impl IntentRecord {
    /// Returns the currently active worker actor name, if any attempt is active or paused.
    pub fn active_worker(&self) -> Option<&str> {
        self.linked_attempts
            .iter()
            .rev()
            .find(|a| matches!(a.state, AttemptState::Active | AttemptState::Paused))
            .map(|a| a.worker_actor.as_str())
    }

    /// Returns the most recent active attempt ID, if any.
    pub fn active_attempt_id(&self) -> Option<u64> {
        self.linked_attempts
            .iter()
            .rev()
            .find(|a| a.state == AttemptState::Active)
            .map(|a| a.attempt_id)
    }

    /// Returns the currently blocked step name while waiting on an unresolved checkpoint.
    pub fn waiting_step(&self) -> Option<&str> {
        self.active_checkpoint
            .as_ref()
            .filter(|cp| !cp.resolved && self.state == IntentState::Waiting)
            .map(|cp| cp.blocked_step.as_str())
    }

    /// Returns idle wakeup count recorded on the latest wait checkpoint (0 if none).
    pub fn idle_wakeups(&self) -> u64 {
        self.active_checkpoint
            .as_ref()
            .map_or(0, |cp| cp.idle_wakeups)
    }

    /// Returns model calls made during wait on the latest wait checkpoint (always 0).
    pub fn model_calls_during_wait(&self) -> u64 {
        self.active_checkpoint
            .as_ref()
            .map_or(0, |cp| cp.model_calls_during_wait)
    }
}

/// Parameters for creating a new persistent [`IntentRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewIntentParams {
    pub owner: String,
    pub objective: String,
    pub scope_references: Vec<String>,
    pub limits: IntentLimits,
    pub success_checks: Vec<String>,
    pub idempotency_key: Option<u64>,
    pub now_tick: u64,
}

/// Fail-closed validation, authority, and state-transition errors for persistent intents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IntentError {
    InvalidIntentId,
    IntentNotFound,
    InvalidOwner,
    InvalidObjective,
    InvalidScope,
    VaultScopeForbidden,
    CoarseTierForbidden,
    InvalidLimits,
    TooManyScopes,
    TooManySuccessChecks,
    InvalidWorker,
    InvalidStep,
    InvalidEventKind,
    InvalidPredicate,
    InvalidResumePolicy,
    InvalidDeadline,
    InvalidTransition,
    UnauthorizedResume,
    StaleWorkerMessage,
    RevisionMismatch,
    BudgetExceeded,
    MissingVerifiedReceipt,
    UnverifiedReceipt,
    ReceiptMismatch,
    NoActiveCheckpoint,
    ModelCallForbiddenWhileWaiting,
    IdempotencyConflict,
    SecretOrGrantForbidden,
    CodecBadFormat,
    CodecMissingField,
    CodecInvalidField,
    InvalidServiceName,
    NoActiveAttempt,
    StoreFull,
}

impl IntentError {
    /// Stable machine-readable error code safe for audit logs and RBus error payloads.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidIntentId => "intent_invalid_id",
            Self::IntentNotFound => "intent_not_found",
            Self::InvalidOwner => "intent_invalid_owner",
            Self::InvalidObjective => "intent_invalid_objective",
            Self::InvalidScope => "intent_invalid_scope",
            Self::VaultScopeForbidden => "vault_scope_forbidden",
            Self::CoarseTierForbidden => "coarse_tier_forbidden",
            Self::InvalidLimits => "intent_invalid_limits",
            Self::TooManyScopes => "intent_too_many_scopes",
            Self::TooManySuccessChecks => "intent_too_many_success_checks",
            Self::InvalidWorker => "intent_invalid_worker",
            Self::InvalidStep => "intent_invalid_step",
            Self::InvalidEventKind => "intent_invalid_event_kind",
            Self::InvalidPredicate => "intent_invalid_predicate",
            Self::InvalidResumePolicy => "intent_invalid_resume_policy",
            Self::InvalidDeadline => "intent_invalid_deadline",
            Self::InvalidTransition => "intent_invalid_transition",
            Self::UnauthorizedResume => "unauthorized_resume",
            Self::StaleWorkerMessage => "stale_worker_message",
            Self::RevisionMismatch => "intent_revision_mismatch",
            Self::BudgetExceeded => "intent_budget_exceeded",
            Self::MissingVerifiedReceipt => "intent_missing_verified_receipt",
            Self::UnverifiedReceipt => "intent_unverified_receipt",
            Self::ReceiptMismatch => "intent_receipt_mismatch",
            Self::NoActiveCheckpoint => "intent_no_active_checkpoint",
            Self::ModelCallForbiddenWhileWaiting => "model_call_forbidden_while_waiting",
            Self::IdempotencyConflict => "intent_idempotency_conflict",
            Self::SecretOrGrantForbidden => "intent_secret_or_grant_forbidden",
            Self::CodecBadFormat => "intent_codec_bad_format",
            Self::CodecMissingField => "intent_codec_missing_field",
            Self::CodecInvalidField => "intent_codec_invalid_field",
            Self::InvalidServiceName => "intent_invalid_service_name",
            Self::NoActiveAttempt => "intent_no_active_attempt",
            Self::StoreFull => "intent_store_full",
        }
    }
}

/// Returns `true` when `token` matches a forbidden `ADR-0002` coarse permission tier.
pub fn is_coarse_tier_token(token: &str) -> bool {
    matches!(
        token.trim().to_ascii_lowercase().as_str(),
        "low"
            | "medium"
            | "high"
            | "total"
            | "all"
            | "*"
            | "tier"
            | "trust_level"
            | "permission_level"
    )
}

/// Validates and canonicalizes a concrete scope reference, strictly rejecting `/vault` and coarse tiers.
pub fn validate_scope_reference(raw: &str) -> Result<String, IntentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_INTENT_TEXT_LEN {
        return Err(IntentError::InvalidScope);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(IntentError::InvalidScope);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(IntentError::CoarseTierForbidden);
    }
    if let Some(svc) = trimmed.strip_prefix("service:") {
        if !is_valid_service_name(svc) {
            return Err(IntentError::InvalidScope);
        }
        return Ok(String::from(trimmed));
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| IntentError::InvalidScope)?;
    if norm == "/vault" || norm.starts_with("/vault/") {
        return Err(IntentError::VaultScopeForbidden);
    }
    Ok(norm)
}

/// Validates a non-empty, single-line, bounded text field and rejects raw secret/grant tokens.
pub(crate) fn validate_clean_text(raw: &str, err: IntentError) -> Result<String, IntentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_INTENT_TEXT_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(err);
    }
    if contains_forbidden_secret_or_grant(trimmed) {
        return Err(IntentError::SecretOrGrantForbidden);
    }
    Ok(String::from(trimmed))
}

/// Sanitizes arbitrary diagnostic text by stripping secrets, grant tokens, `/vault`, and controls.
pub fn redact_intent_text(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len().min(MAX_INTENT_TEXT_LEN));
    let mut i = 0usize;

    while i < bytes.len() && out.len() < MAX_INTENT_TEXT_LEN {
        let rest = &input[i..];
        if let Some(n) = match_ci_prefix(rest, "bearer ") {
            out.push_str("[REDACTED_SECRET]");
            i += n + consume_secret_value(&input[i + n..]);
            continue;
        }
        if let Some(n) = match_any_kv_secret_prefix(rest) {
            out.push_str("[REDACTED_SECRET]");
            i += n + consume_secret_value(&input[i + n..]);
            continue;
        }
        if rest.starts_with("sk-") && is_token_boundary(bytes, i) {
            out.push_str("[REDACTED_SECRET]");
            i += 3 + consume_secret_value(&input[i + 3..]);
            continue;
        }
        if rest.starts_with("ghp_") && is_token_boundary(bytes, i) {
            out.push_str("[REDACTED_SECRET]");
            i += 4 + consume_secret_value(&input[i + 4..]);
            continue;
        }
        if is_vault_path_at(rest, bytes, i) {
            out.push_str("[REDACTED_VAULT]");
            i += 6 + consume_path_tail(&input[i + 6..]);
            continue;
        }
        let ch = rest.chars().next().expect("valid utf-8 boundary");
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > MAX_INTENT_TEXT_LEN {
            break;
        }
        out.push(safe);
        i += ch.len_utf8();
    }
    out
}

/// Returns `true` if `input` contains any raw secret, grant token, or `/vault` path reference.
pub fn contains_forbidden_secret_or_grant(input: &str) -> bool {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &input[i..];
        if match_ci_prefix(rest, "bearer ").is_some()
            || match_any_kv_secret_prefix(rest).is_some()
            || (rest.starts_with("sk-") && is_token_boundary(bytes, i))
            || (rest.starts_with("ghp_") && is_token_boundary(bytes, i))
            || is_vault_path_at(rest, bytes, i)
        {
            return true;
        }
        let ch = rest.chars().next().expect("valid utf-8 boundary");
        i += ch.len_utf8();
    }
    false
}

fn match_any_kv_secret_prefix(rest: &str) -> Option<usize> {
    for pat in [
        "token=",
        "password=",
        "api_key=",
        "secret=",
        "grant_token=",
        "live_grant=",
        "grant_id=",
    ] {
        if let Some(n) = match_ci_prefix(rest, pat) {
            return Some(n);
        }
    }
    None
}

fn match_ci_prefix(rest: &str, needle_lower: &str) -> Option<usize> {
    let n = needle_lower.len();
    if rest.len() < n {
        return None;
    }
    if rest.as_bytes()[..n].eq_ignore_ascii_case(needle_lower.as_bytes()) {
        Some(n)
    } else {
        None
    }
}

fn is_token_boundary(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    !prev.is_ascii_alphanumeric() && prev != b'_' && prev != b'-'
}

fn is_vault_path_at(rest: &str, bytes: &[u8], idx: usize) -> bool {
    if !rest.starts_with("/vault") {
        return false;
    }
    if idx > 0 {
        let prev = bytes[idx - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' || prev == b'/' {
            return false;
        }
    }
    let after = rest.as_bytes().get(6).copied();
    matches!(
        after,
        None | Some(b'/' | b' ' | b'\t' | b'\n' | b'\r' | b',' | b';' | b')' | b']' | b'"' | b'\'')
    )
}

fn consume_secret_value(rest: &str) -> usize {
    let mut n = 0usize;
    for ch in rest.chars() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | ')' | ']' | '"' | '\'') {
            break;
        }
        n += ch.len_utf8();
    }
    n
}

fn consume_path_tail(rest: &str) -> usize {
    let mut n = 0usize;
    for ch in rest.chars() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | ')' | ']' | '"' | '\'') {
            break;
        }
        n += ch.len_utf8();
    }
    n
}
