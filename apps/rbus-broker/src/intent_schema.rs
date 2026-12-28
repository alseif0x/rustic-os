// SPDX-License-Identifier: Apache-2.0
//! RBus schema descriptors, strictly RAM-only runtime state (`ADR-0005`), request parsers,
//! error mapping, and redacted payload encoders for `#352` Persistent Intent and `#312`
//! Predicate-Verified Continuation.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    IntentError, IntentId, IntentRecord, IntentRecoveryReport, IntentStore, redact_intent_text,
};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SubjectId, Value,
};

use crate::contract_schema::{encode_str_list, kv, parse_u64_arg, sv};
use crate::engine::ExecFailure;

/// Strictly RAM-only broker runtime state for `#352` Persistent Intents and `#312`
/// Predicate-Verified Continuation checkpoints.
///
/// Never writes into `RusticFS` metadata sectors (`ADR-0005`). On `session.lock` or
/// `agent.stop_all`, active intents transition safely into `Suspended` with zero live grants
/// and active leases released strictly once.
#[derive(Clone, Debug)]
pub(crate) struct IntentRuntimeState {
    pub(crate) store: IntentStore,
    pub(crate) owner_subjects: BTreeMap<u64, SubjectId>,
    pub(crate) worker_subjects: BTreeMap<u64, SubjectId>,
    pub(crate) last_tick: u64,
    pub(crate) lock_suspend_count: u64,
}

impl Default for IntentRuntimeState {
    fn default() -> Self {
        Self::new()
    }
}

impl IntentRuntimeState {
    pub fn new() -> Self {
        Self {
            store: IntentStore::new(),
            owner_subjects: BTreeMap::new(),
            worker_subjects: BTreeMap::new(),
            last_tick: 0,
            lock_suspend_count: 0,
        }
    }

    /// Suspends all active intents on `session.lock` with zero revived grants and single lease
    /// release, incrementing boot/lock generation to fence stale workers.
    pub fn suspend_on_lock(&mut self) -> IntentRecoveryReport {
        self.last_tick = self.last_tick.saturating_add(1);
        self.lock_suspend_count = self.lock_suspend_count.saturating_add(1);
        self.store.recover_after_reboot(self.last_tick)
    }

    /// Suspends all active intents immediately on `agent.stop_all`.
    pub fn suspend_all_active(&mut self, reason: &str, tick: u64) -> u64 {
        self.last_tick = self.last_tick.max(tick);
        self.store.suspend_all_active(reason, tick)
    }

    /// Tracks the highest broker tick seen by intent operations.
    pub fn observe_tick(&mut self, tick: u64) {
        self.last_tick = self.last_tick.max(tick);
    }
}

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Returns the exact 9 `service:agent` RBus action descriptors for `#352` & `#312`.
pub(crate) fn intent_action_descs() -> Vec<ActionDesc> {
    vec![
        ActionDesc {
            name: String::from("intent_create"),
            description: String::from(
                "Create a versioned persistent intent (rustic-intent-v1) with optional idempotency key and zero persisted grants",
            ),
            required_action: ActionMask::CREATE,
            params: vec![
                p(
                    "objective",
                    ParamType::Str,
                    true,
                    "Persistent goal objective",
                ),
                p(
                    "owner",
                    ParamType::Str,
                    false,
                    "Authenticated principal (bound to caller; admin may specify)",
                ),
                p(
                    "scopes",
                    ParamType::Str,
                    false,
                    "Concrete workspace/service scope references (rejects /vault and coarse tiers)",
                ),
                p(
                    "time_limit_ms",
                    ParamType::U64,
                    false,
                    "Finite intent time cap in ms",
                ),
                p(
                    "spend_ceiling_minor",
                    ParamType::U64,
                    false,
                    "Spend ceiling in minor currency units",
                ),
                p(
                    "success_checks",
                    ParamType::Str,
                    false,
                    "Comma-separated or list verification criteria",
                ),
                p(
                    "idempotency_key",
                    ParamType::U64,
                    false,
                    "Optional request deduplication key",
                ),
            ],
        },
        ActionDesc {
            name: String::from("intent_inspect"),
            description: String::from(
                "Inspect a single persistent intent by intent_id or list visible intents",
            ),
            required_action: ActionMask::READ,
            params: vec![p(
                "intent_id",
                ParamType::U64,
                false,
                "Intent ID to inspect (omit to list all)",
            )],
        },
        ActionDesc {
            name: String::from("intent_pause"),
            description: String::from(
                "Pause an active intent into suspended state, releasing only its owned leases once",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Intent ID to pause"),
                p("reason", ParamType::Str, false, "Optional pause reason"),
            ],
        },
        ActionDesc {
            name: String::from("intent_resume"),
            description: String::from(
                "Start or resume an intent under live ADR-0002 authority verification",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Intent ID to resume"),
                p(
                    "worker_actor",
                    ParamType::Str,
                    false,
                    "Worker actor identity (defaults to authenticated caller)",
                ),
                p(
                    "expected_revision",
                    ParamType::Str,
                    false,
                    "Optional pinned target/code revision",
                ),
                p(
                    "authorized",
                    ParamType::Bool,
                    false,
                    "Explicit authorization flag (non-admin also checked against live ADR-0002 grants)",
                ),
            ],
        },
        ActionDesc {
            name: String::from("intent_cancel"),
            description: String::from(
                "Cancel a non-terminal intent, releasing its leases once while preserving evidence and sibling intents",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Intent ID to cancel"),
                p(
                    "reason",
                    ParamType::Str,
                    false,
                    "Optional cancellation reason",
                ),
            ],
        },
        ActionDesc {
            name: String::from("intent_handoff"),
            description: String::from(
                "Hand off an intent to a replacement worker and optional mission ID while preserving history",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Intent ID to hand off"),
                p(
                    "new_worker",
                    ParamType::Str,
                    true,
                    "Replacement worker actor",
                ),
                p(
                    "new_mission_id",
                    ParamType::U64,
                    false,
                    "Optional mission ID linked to the replacement attempt",
                ),
                p(
                    "reason",
                    ParamType::Str,
                    false,
                    "Optional failure or handoff reason preserved on prior attempt",
                ),
            ],
        },
        ActionDesc {
            name: String::from("intent_wait"),
            description: String::from(
                "Enter a predicate-verified wait checkpoint releasing inference resources (zero model calls while waiting)",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Intent ID entering wait"),
                p(
                    "blocked_step",
                    ParamType::Str,
                    true,
                    "Blocked step identifier",
                ),
                p(
                    "expected_event",
                    ParamType::Str,
                    true,
                    "build_complete|device_connected|reply_received|connection_ready|memory_below|time_window",
                ),
                p(
                    "predicate_target",
                    ParamType::Str,
                    true,
                    "Exact expected event target / device identifier",
                ),
                p(
                    "expected_revision",
                    ParamType::Str,
                    false,
                    "Optional code revision pinned across the wait",
                ),
                p(
                    "deadline_tick",
                    ParamType::U64,
                    true,
                    "Monotonic deadline tick after which the wait fails cleanly",
                ),
                p(
                    "retry_limit",
                    ParamType::U64,
                    false,
                    "Optional retry cap on wake revalidation",
                ),
                p(
                    "resume_policy",
                    ParamType::Str,
                    false,
                    "notify_only|resume_when_authorized|cancel",
                ),
                p(
                    "allow_independent_steps",
                    ParamType::Bool,
                    false,
                    "Allow independent steps to proceed while blocked step waits",
                ),
            ],
        },
        ActionDesc {
            name: String::from("intent_event"),
            description: String::from(
                "Deliver a raw event notification to verify against the active wait predicate and revalidate authority before resume",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Waiting intent ID"),
                p(
                    "event_kind",
                    ParamType::Str,
                    true,
                    "build_complete|device_connected|reply_received|connection_ready|memory_below|time_window",
                ),
                p(
                    "event_target",
                    ParamType::Str,
                    true,
                    "Observed event target",
                ),
                p(
                    "verified_payload",
                    ParamType::Str,
                    false,
                    "Optional verified observation payload",
                ),
                p(
                    "current_revision",
                    ParamType::Str,
                    false,
                    "Observed current code/target revision",
                ),
                p(
                    "permission_valid",
                    ParamType::Bool,
                    false,
                    "Effective permission flag (non-admin intersected with live ADR-0002 grants)",
                ),
                p(
                    "cost_within_budget",
                    ParamType::Bool,
                    false,
                    "Whether projected cost remains within budget",
                ),
                p(
                    "event_id",
                    ParamType::Str,
                    false,
                    "Optional idempotency event identifier",
                ),
            ],
        },
        ActionDesc {
            name: String::from("intent_complete"),
            description: String::from(
                "Complete an intent using a matching verified proof receipt ID",
            ),
            required_action: ActionMask::WRITE,
            params: vec![
                p("intent_id", ParamType::U64, true, "Intent ID to complete"),
                p(
                    "receipt_id",
                    ParamType::U64,
                    true,
                    "Matching verified ProofReceipt ID from receipt ledger",
                ),
            ],
        },
    ]
}

pub(crate) fn require_intent_id(req: &CallRequest) -> Result<IntentId, ExecFailure> {
    parse_u64_arg(req, "intent_id")?
        .and_then(IntentId::new)
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_intent_id"))
}

pub(crate) fn map_intent_err(err: IntentError) -> ExecFailure {
    let rb = match err {
        IntentError::IntentNotFound => RBusError::NotFound,
        IntentError::VaultScopeForbidden
        | IntentError::CoarseTierForbidden
        | IntentError::UnauthorizedResume
        | IntentError::StaleWorkerMessage
        | IntentError::ModelCallForbiddenWhileWaiting
        | IntentError::SecretOrGrantForbidden
        | IntentError::BudgetExceeded => RBusError::Denied,
        IntentError::InvalidTransition
        | IntentError::RevisionMismatch
        | IntentError::IdempotencyConflict
        | IntentError::ReceiptMismatch => RBusError::Conflict,
        _ => RBusError::Invalid,
    };
    ExecFailure {
        error: rb,
        detail: err.code(),
        new_version: None,
        payload: Value::Map(vec![
            kv("error", sv(err.code())),
            kv("message", Value::Str(format!("{err:?}"))),
        ]),
    }
}

pub(crate) fn encode_u64_list(items: &[u64]) -> Value {
    Value::List(items.iter().map(|&n| Value::U64(n)).collect())
}

/// Encodes a single [`IntentRecord`] into the exact 16-key `intent_inspect` map.
pub(crate) fn encode_intent_inspect(rec: &IntentRecord, active_leases: u64) -> Value {
    Value::Map(vec![
        kv("intent_id", Value::U64(rec.id.raw())),
        kv("state", sv(rec.state.as_str())),
        kv("state_version", Value::U64(rec.state_version)),
        kv("owner", sv(&redact_intent_text(&rec.owner))),
        kv("objective", sv(&redact_intent_text(&rec.objective))),
        kv("scopes", encode_str_list(&rec.scope_references)),
        kv("linked_missions", encode_u64_list(&rec.linked_mission_ids)),
        kv(
            "attempt_count",
            Value::U64(rec.linked_attempts.len() as u64),
        ),
        kv(
            "active_worker",
            rec.active_worker()
                .map_or(Value::Null, |w| sv(&redact_intent_text(w))),
        ),
        kv("blockers", encode_str_list(&rec.blockers)),
        kv("receipt_ids", encode_u64_list(&rec.verified_receipt_ids)),
        kv("active_leases", Value::U64(active_leases)),
        kv(
            "waiting_step",
            rec.waiting_step()
                .map_or(Value::Null, |s| sv(&redact_intent_text(s))),
        ),
        kv("idle_wakeups", Value::U64(rec.idle_wakeups())),
        kv(
            "model_calls_during_wait",
            Value::U64(rec.model_calls_during_wait()),
        ),
        kv(
            "last_wake_explanation",
            rec.last_wake_explanation
                .as_deref()
                .map_or(Value::Null, |e| sv(&redact_intent_text(e))),
        ),
    ])
}
