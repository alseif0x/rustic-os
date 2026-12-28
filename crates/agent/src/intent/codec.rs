// SPDX-License-Identifier: Apache-2.0
//! Deterministic zero-serde text codec for [`IntentStore`] (`rustic-intent-v1`).
//!
//! Strictly excludes live capability grants and secret tokens on serialization and fails closed
//! if a persisted document contains any secret, grant field, `/vault` scope, or coarse tier.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::continuation::{ResumePolicy, WaitCheckpoint, WaitEventKind, WaitPredicate};
use super::store::{IdempotencyRecord, IntentRecoveryReport, IntentStore};
use super::{
    AttemptState, INTENT_SCHEMA_VERSION, IntentAttempt, IntentError, IntentId, IntentLimits,
    IntentRecord, IntentState, PendingTransition, ServiceLease, contains_forbidden_secret_or_grant,
    redact_intent_text, validate_scope_reference,
};

const FORBIDDEN_PERSISTED_KEYS: &[&str] = &[
    "grant",
    "grants",
    "grant_id",
    "grant_ids",
    "grant_token",
    "live_grant",
    "live_grants",
    "secret",
    "secrets",
    "token",
    "password",
    "api_key",
    "credential",
    "credentials",
    "tier",
    "trust_level",
    "permission_level",
];

/// Serializes `store` into a deterministic `rustic-intent-v1` text document.
///
/// Redacts any secret markers and never writes live grants or credentials.
pub fn serialize_intent_store(store: &IntentStore) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "schema_version={INTENT_SCHEMA_VERSION}");
    let _ = writeln!(out, "next_intent_id={}", store.next_intent_id);
    let _ = writeln!(out, "next_attempt_id={}", store.next_attempt_id);
    let _ = writeln!(out, "next_lease_id={}", store.next_lease_id);
    let _ = writeln!(out, "next_checkpoint_id={}", store.next_checkpoint_id);
    let _ = writeln!(out, "boot_generation={}", store.boot_generation);

    for rec in &store.intents {
        let _ = writeln!(out, "[intent]");
        let _ = writeln!(out, "id={}", rec.id.raw());
        let _ = writeln!(out, "owner={}", esc(&redact_intent_text(&rec.owner)));
        let _ = writeln!(
            out,
            "objective={}",
            esc(&redact_intent_text(&rec.objective))
        );
        let _ = writeln!(out, "state={}", rec.state.as_str());
        let _ = writeln!(out, "state_version={}", rec.state_version);
        let _ = writeln!(out, "created_tick={}", rec.created_tick);
        let _ = writeln!(out, "updated_tick={}", rec.updated_tick);
        let _ = writeln!(out, "time_limit_ms={}", rec.limits.time_limit_ms);
        let _ = writeln!(
            out,
            "spend_ceiling_minor={}",
            rec.limits.spend_ceiling_minor
        );
        let _ = writeln!(out, "spent_minor={}", rec.limits.spent_minor);
        let _ = writeln!(out, "retry_limit={}", rec.limits.retry_limit);
        for scope in &rec.scope_references {
            let _ = writeln!(out, "scope={}", esc(&redact_intent_text(scope)));
        }
        for chk in &rec.success_checks {
            let _ = writeln!(out, "success_check={}", esc(&redact_intent_text(chk)));
        }
        for &mid in &rec.linked_mission_ids {
            let _ = writeln!(out, "linked_mission={mid}");
        }
        for blocker in &rec.blockers {
            let _ = writeln!(out, "blocker={}", esc(&redact_intent_text(blocker)));
        }
        for &rid in &rec.verified_receipt_ids {
            let _ = writeln!(out, "verified_receipt={rid}");
        }
        for step in &rec.completed_steps {
            let _ = writeln!(out, "completed_step={}", esc(&redact_intent_text(step)));
        }
        if let Some(ref rev) = rec.pinned_revision {
            let _ = writeln!(out, "pinned_revision={}", esc(&redact_intent_text(rev)));
        }
        if let Some(ref expl) = rec.last_wake_explanation {
            let _ = writeln!(
                out,
                "last_wake_explanation={}",
                esc(&redact_intent_text(expl))
            );
        }
        if let Some(ref pt) = rec.pending_transition {
            let _ = writeln!(
                out,
                "pending_transition={}|{}|{}|{}",
                pt.from.as_str(),
                pt.to.as_str(),
                pt.started_tick,
                esc(&redact_intent_text(&pt.reason))
            );
        }
        for att in &rec.linked_attempts {
            let _ = writeln!(out, "[attempt]");
            let _ = writeln!(out, "intent_id={}", rec.id.raw());
            let _ = writeln!(out, "attempt_id={}", att.attempt_id);
            let _ = writeln!(
                out,
                "worker_actor={}",
                esc(&redact_intent_text(&att.worker_actor))
            );
            if let Some(mid) = att.mission_id {
                let _ = writeln!(out, "mission_id={mid}");
            }
            let _ = writeln!(out, "state={}", att.state.as_str());
            if let Some(ref fr) = att.failure_reason {
                let _ = writeln!(out, "failure_reason={}", esc(&redact_intent_text(fr)));
            }
            let _ = writeln!(out, "boot_generation={}", att.boot_generation);
            let _ = writeln!(out, "started_tick={}", att.started_tick);
            if let Some(et) = att.ended_tick {
                let _ = writeln!(out, "ended_tick={et}");
            }
            for &pid in &att.owned_pids {
                let _ = writeln!(out, "owned_pid={pid}");
            }
            for &lid in &att.shared_service_leases {
                let _ = writeln!(out, "lease_ref={lid}");
            }
        }
        if let Some(ref cp) = rec.active_checkpoint {
            let _ = writeln!(out, "[checkpoint]");
            let _ = writeln!(out, "intent_id={}", rec.id.raw());
            let _ = writeln!(out, "checkpoint_id={}", cp.checkpoint_id);
            let _ = writeln!(
                out,
                "blocked_step={}",
                esc(&redact_intent_text(&cp.blocked_step))
            );
            for dep in &cp.dependencies {
                let _ = writeln!(out, "dependency={}", esc(&redact_intent_text(dep)));
            }
            let _ = writeln!(out, "expected_event={}", cp.expected_event.as_str());
            let _ = writeln!(
                out,
                "predicate_target={}",
                esc(&redact_intent_text(&cp.verification_predicate.target))
            );
            if let Some(ref m) = cp.verification_predicate.expected_model {
                let _ = writeln!(out, "expected_model={}", esc(&redact_intent_text(m)));
            }
            if let Some(ref s) = cp.verification_predicate.expected_serial {
                let _ = writeln!(out, "expected_serial={}", esc(&redact_intent_text(s)));
            }
            if let Some(ref r) = cp.verification_predicate.expected_revision {
                let _ = writeln!(out, "expected_revision={}", esc(&redact_intent_text(r)));
            }
            if let Some(lo) = cp.verification_predicate.min_threshold {
                let _ = writeln!(out, "min_threshold={lo}");
            }
            if let Some(hi) = cp.verification_predicate.max_threshold {
                let _ = writeln!(out, "max_threshold={hi}");
            }
            if let Some(ref p) = cp.verification_predicate.expected_payload {
                let _ = writeln!(out, "expected_payload={}", esc(&redact_intent_text(p)));
            }
            let _ = writeln!(out, "deadline_tick={}", cp.deadline_tick);
            let _ = writeln!(out, "retry_limit={}", cp.retry_limit);
            let _ = writeln!(out, "retry_count={}", cp.retry_count);
            let _ = writeln!(out, "cancellation_handle={}", cp.cancellation_handle);
            let _ = writeln!(out, "resume_policy={}", cp.resume_policy.as_str());
            let _ = writeln!(
                out,
                "allow_independent_steps={}",
                cp.allow_independent_steps
            );
            let _ = writeln!(out, "backoff_ticks={}", cp.backoff_ticks);
            let _ = writeln!(out, "idle_wakeups={}", cp.idle_wakeups);
            let _ = writeln!(
                out,
                "model_calls_during_wait={}",
                cp.model_calls_during_wait
            );
            let _ = writeln!(out, "resolved={}", cp.resolved);
            let _ = writeln!(out, "inference_released={}", cp.inference_released);
            let _ = writeln!(out, "resume_count={}", cp.resume_count);
            let _ = writeln!(out, "next_allowed_eval_tick={}", cp.next_allowed_eval_tick);
            let _ = writeln!(out, "replayed_effects_count={}", cp.replayed_effects_count);
            for eid in &cp.consumed_event_ids {
                let _ = writeln!(out, "consumed_event={}", esc(&redact_intent_text(eid)));
            }
        }
    }

    for lease in &store.leases {
        let _ = writeln!(out, "[lease]");
        let _ = writeln!(out, "lease_id={}", lease.lease_id);
        let _ = writeln!(out, "intent_id={}", lease.intent_id.raw());
        let _ = writeln!(out, "attempt_id={}", lease.attempt_id);
        let _ = writeln!(
            out,
            "service_name={}",
            esc(&redact_intent_text(&lease.service_name))
        );
        let _ = writeln!(out, "charge_minor={}", lease.charge_minor);
        let _ = writeln!(out, "released={}", lease.released);
        let _ = writeln!(out, "release_count={}", lease.release_count);
        let _ = writeln!(out, "acquired_tick={}", lease.acquired_tick);
        if let Some(rt) = lease.released_tick {
            let _ = writeln!(out, "released_tick={rt}");
        }
    }

    for idem in &store.idempotency {
        let _ = writeln!(out, "[idempotency]");
        let _ = writeln!(out, "owner={}", esc(&redact_intent_text(&idem.owner)));
        let _ = writeln!(out, "key={}", idem.key);
        let _ = writeln!(out, "fingerprint={}", idem.fingerprint);
        let _ = writeln!(out, "intent_id={}", idem.intent_id.raw());
    }

    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Header,
    Intent,
    Attempt,
    Checkpoint,
    Lease,
    Idempotency,
}

/// Parses a serialized `rustic-intent-v1` document, failing closed on any secret, grant token,
/// `/vault` scope, coarse tier, or unknown/corrupt field.
pub fn parse_intent_store(raw: &str) -> Result<IntentStore, IntentError> {
    let mut store = IntentStore::new();
    let mut seen_schema = false;
    let mut section = Section::Header;
    let mut cur_intent: Option<IntentRecord> = None;
    let mut cur_attempt: Option<(u64, IntentAttempt)> = None;
    let mut cur_cp: Option<(u64, WaitCheckpoint)> = None;
    let mut cur_lease: Option<ServiceLease> = None;
    let mut cur_idem: Option<IdempotencyRecord> = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush_section(
                &mut store,
                &mut cur_intent,
                &mut cur_attempt,
                &mut cur_cp,
                &mut cur_lease,
                &mut cur_idem,
            )?;
            section = match line {
                "[intent]" => {
                    cur_intent = Some(empty_intent());
                    Section::Intent
                }
                "[attempt]" => {
                    cur_attempt = Some((0, empty_attempt()));
                    Section::Attempt
                }
                "[checkpoint]" => {
                    cur_cp = Some((0, empty_checkpoint()));
                    Section::Checkpoint
                }
                "[lease]" => {
                    cur_lease = Some(empty_lease());
                    Section::Lease
                }
                "[idempotency]" => {
                    cur_idem = Some(empty_idem());
                    Section::Idempotency
                }
                _ => return Err(IntentError::CodecBadFormat),
            };
            continue;
        }

        let Some((key, val_raw)) = line.split_once('=') else {
            return Err(IntentError::CodecBadFormat);
        };
        let key = key.trim();
        if FORBIDDEN_PERSISTED_KEYS
            .iter()
            .any(|fk| key.eq_ignore_ascii_case(fk))
        {
            return Err(IntentError::SecretOrGrantForbidden);
        }
        let val = unesc(val_raw.trim())?;
        if contains_forbidden_secret_or_grant(&val) {
            return Err(IntentError::SecretOrGrantForbidden);
        }

        match section {
            Section::Header => match key {
                "schema_version" => {
                    if val != INTENT_SCHEMA_VERSION {
                        return Err(IntentError::CodecBadFormat);
                    }
                    seen_schema = true;
                }
                "next_intent_id" => store.next_intent_id = parse_u64(&val)?,
                "next_attempt_id" => store.next_attempt_id = parse_u64(&val)?,
                "next_lease_id" => store.next_lease_id = parse_u64(&val)?,
                "next_checkpoint_id" => store.next_checkpoint_id = parse_u64(&val)?,
                "boot_generation" => store.boot_generation = parse_u64(&val)?,
                _ => return Err(IntentError::CodecInvalidField),
            },
            Section::Intent => {
                let rec = cur_intent.as_mut().ok_or(IntentError::CodecBadFormat)?;
                apply_intent_field(rec, key, &val)?;
            }
            Section::Attempt => {
                let (iid, att) = cur_attempt.as_mut().ok_or(IntentError::CodecBadFormat)?;
                apply_attempt_field(iid, att, key, &val)?;
            }
            Section::Checkpoint => {
                let (iid, cp) = cur_cp.as_mut().ok_or(IntentError::CodecBadFormat)?;
                apply_checkpoint_field(iid, cp, key, &val)?;
            }
            Section::Lease => {
                let lease = cur_lease.as_mut().ok_or(IntentError::CodecBadFormat)?;
                apply_lease_field(lease, key, &val)?;
            }
            Section::Idempotency => {
                let idem = cur_idem.as_mut().ok_or(IntentError::CodecBadFormat)?;
                match key {
                    "owner" => idem.owner = val,
                    "key" => idem.key = parse_u64(&val)?,
                    "fingerprint" => idem.fingerprint = parse_u64(&val)?,
                    "intent_id" => {
                        idem.intent_id =
                            IntentId::new(parse_u64(&val)?).ok_or(IntentError::CodecInvalidField)?
                    }
                    _ => return Err(IntentError::CodecInvalidField),
                }
            }
        }
    }

    flush_section(
        &mut store,
        &mut cur_intent,
        &mut cur_attempt,
        &mut cur_cp,
        &mut cur_lease,
        &mut cur_idem,
    )?;

    if !seen_schema {
        return Err(IntentError::CodecMissingField);
    }
    Ok(store)
}

/// Parses a persisted store and immediately performs zero-grant reboot recovery.
pub fn recover_store_from_text(
    raw: &str,
    now_tick: u64,
) -> Result<(IntentStore, IntentRecoveryReport), IntentError> {
    let mut store = parse_intent_store(raw)?;
    let report = store.recover_after_reboot(now_tick);
    Ok((store, report))
}

fn flush_section(
    store: &mut IntentStore,
    cur_intent: &mut Option<IntentRecord>,
    cur_attempt: &mut Option<(u64, IntentAttempt)>,
    cur_cp: &mut Option<(u64, WaitCheckpoint)>,
    cur_lease: &mut Option<ServiceLease>,
    cur_idem: &mut Option<IdempotencyRecord>,
) -> Result<(), IntentError> {
    if let Some(rec) = cur_intent.take() {
        if rec.id.raw() == 0 || rec.owner.is_empty() || rec.objective.is_empty() {
            return Err(IntentError::CodecMissingField);
        }
        store.intents.push(rec);
    }
    if let Some((iid, att)) = cur_attempt.take() {
        let target = store
            .intents
            .iter_mut()
            .find(|r| r.id.raw() == iid)
            .ok_or(IntentError::CodecInvalidField)?;
        if att.attempt_id == 0 || att.worker_actor.is_empty() {
            return Err(IntentError::CodecMissingField);
        }
        target.linked_attempts.push(att);
    }
    if let Some((iid, cp)) = cur_cp.take() {
        let target = store
            .intents
            .iter_mut()
            .find(|r| r.id.raw() == iid)
            .ok_or(IntentError::CodecInvalidField)?;
        if cp.checkpoint_id == 0 || cp.blocked_step.is_empty() {
            return Err(IntentError::CodecMissingField);
        }
        target.active_checkpoint = Some(cp);
    }
    if let Some(lease) = cur_lease.take() {
        if lease.lease_id == 0 || lease.intent_id.raw() == 0 || lease.service_name.is_empty() {
            return Err(IntentError::CodecMissingField);
        }
        store.leases.push(lease);
    }
    if let Some(idem) = cur_idem.take() {
        if idem.owner.is_empty() || idem.intent_id.raw() == 0 {
            return Err(IntentError::CodecMissingField);
        }
        store.idempotency.push(idem);
    }
    Ok(())
}

fn apply_intent_field(rec: &mut IntentRecord, key: &str, val: &str) -> Result<(), IntentError> {
    match key {
        "id" => rec.id = IntentId::new(parse_u64(val)?).ok_or(IntentError::CodecInvalidField)?,
        "owner" => rec.owner = String::from(val),
        "objective" => rec.objective = String::from(val),
        "state" => rec.state = IntentState::parse(val).ok_or(IntentError::CodecInvalidField)?,
        "state_version" => rec.state_version = parse_u64(val)?,
        "created_tick" => rec.created_tick = parse_u64(val)?,
        "updated_tick" => rec.updated_tick = parse_u64(val)?,
        "time_limit_ms" => rec.limits.time_limit_ms = parse_u64(val)?,
        "spend_ceiling_minor" => rec.limits.spend_ceiling_minor = parse_u64(val)?,
        "spent_minor" => rec.limits.spent_minor = parse_u64(val)?,
        "retry_limit" => rec.limits.retry_limit = parse_u32(val)?,
        "scope" => rec.scope_references.push(validate_scope_reference(val)?),
        "success_check" => rec.success_checks.push(String::from(val)),
        "linked_mission" => rec.linked_mission_ids.push(parse_u64(val)?),
        "blocker" => rec.blockers.push(String::from(val)),
        "verified_receipt" => rec.verified_receipt_ids.push(parse_u64(val)?),
        "completed_step" => rec.completed_steps.push(String::from(val)),
        "pinned_revision" => rec.pinned_revision = Some(String::from(val)),
        "last_wake_explanation" => rec.last_wake_explanation = Some(String::from(val)),
        "pending_transition" => {
            let mut parts = val.splitn(4, '|');
            let from = parts
                .next()
                .and_then(IntentState::parse)
                .ok_or(IntentError::CodecInvalidField)?;
            let to = parts
                .next()
                .and_then(IntentState::parse)
                .ok_or(IntentError::CodecInvalidField)?;
            let started_tick = parse_u64(parts.next().ok_or(IntentError::CodecInvalidField)?)?;
            let reason = String::from(parts.next().ok_or(IntentError::CodecInvalidField)?);
            rec.pending_transition = Some(PendingTransition {
                from,
                to,
                reason,
                started_tick,
            });
        }
        _ => return Err(IntentError::CodecInvalidField),
    }
    Ok(())
}

fn apply_attempt_field(
    iid: &mut u64,
    att: &mut IntentAttempt,
    key: &str,
    val: &str,
) -> Result<(), IntentError> {
    match key {
        "intent_id" => *iid = parse_u64(val)?,
        "attempt_id" => att.attempt_id = parse_u64(val)?,
        "worker_actor" => att.worker_actor = String::from(val),
        "mission_id" => att.mission_id = Some(parse_u64(val)?),
        "state" => att.state = AttemptState::parse(val).ok_or(IntentError::CodecInvalidField)?,
        "failure_reason" => att.failure_reason = Some(String::from(val)),
        "boot_generation" => att.boot_generation = parse_u64(val)?,
        "started_tick" => att.started_tick = parse_u64(val)?,
        "ended_tick" => att.ended_tick = Some(parse_u64(val)?),
        "owned_pid" => att.owned_pids.push(parse_u64(val)?),
        "lease_ref" => att.shared_service_leases.push(parse_u64(val)?),
        _ => return Err(IntentError::CodecInvalidField),
    }
    Ok(())
}

fn apply_checkpoint_field(
    iid: &mut u64,
    cp: &mut WaitCheckpoint,
    key: &str,
    val: &str,
) -> Result<(), IntentError> {
    match key {
        "intent_id" => *iid = parse_u64(val)?,
        "checkpoint_id" => cp.checkpoint_id = parse_u64(val)?,
        "blocked_step" => cp.blocked_step = String::from(val),
        "dependency" => cp.dependencies.push(String::from(val)),
        "expected_event" => {
            cp.expected_event = WaitEventKind::parse(val).ok_or(IntentError::CodecInvalidField)?;
        }
        "predicate_target" => cp.verification_predicate.target = String::from(val),
        "expected_model" => cp.verification_predicate.expected_model = Some(String::from(val)),
        "expected_serial" => cp.verification_predicate.expected_serial = Some(String::from(val)),
        "expected_revision" => {
            cp.verification_predicate.expected_revision = Some(String::from(val))
        }
        "min_threshold" => cp.verification_predicate.min_threshold = Some(parse_u64(val)?),
        "max_threshold" => cp.verification_predicate.max_threshold = Some(parse_u64(val)?),
        "expected_payload" => cp.verification_predicate.expected_payload = Some(String::from(val)),
        "deadline_tick" => cp.deadline_tick = parse_u64(val)?,
        "retry_limit" => cp.retry_limit = parse_u32(val)?,
        "retry_count" => cp.retry_count = parse_u32(val)?,
        "cancellation_handle" => cp.cancellation_handle = parse_u64(val)?,
        "resume_policy" => {
            cp.resume_policy = ResumePolicy::parse(val).ok_or(IntentError::CodecInvalidField)?;
        }
        "allow_independent_steps" => cp.allow_independent_steps = parse_bool(val)?,
        "backoff_ticks" => cp.backoff_ticks = parse_u64(val)?,
        "idle_wakeups" => cp.idle_wakeups = parse_u64(val)?,
        "model_calls_during_wait" => cp.model_calls_during_wait = parse_u64(val)?,
        "resolved" => cp.resolved = parse_bool(val)?,
        "inference_released" => cp.inference_released = parse_bool(val)?,
        "resume_count" => cp.resume_count = parse_u64(val)?,
        "next_allowed_eval_tick" => cp.next_allowed_eval_tick = parse_u64(val)?,
        "replayed_effects_count" => cp.replayed_effects_count = parse_u64(val)?,
        "consumed_event" => cp.consumed_event_ids.push(String::from(val)),
        _ => return Err(IntentError::CodecInvalidField),
    }
    Ok(())
}

fn apply_lease_field(lease: &mut ServiceLease, key: &str, val: &str) -> Result<(), IntentError> {
    match key {
        "lease_id" => lease.lease_id = parse_u64(val)?,
        "intent_id" => {
            lease.intent_id =
                IntentId::new(parse_u64(val)?).ok_or(IntentError::CodecInvalidField)?;
        }
        "attempt_id" => lease.attempt_id = parse_u64(val)?,
        "service_name" => lease.service_name = String::from(val),
        "charge_minor" => lease.charge_minor = parse_u64(val)?,
        "released" => lease.released = parse_bool(val)?,
        "release_count" => lease.release_count = parse_u32(val)?,
        "acquired_tick" => lease.acquired_tick = parse_u64(val)?,
        "released_tick" => lease.released_tick = Some(parse_u64(val)?),
        _ => return Err(IntentError::CodecInvalidField),
    }
    Ok(())
}

fn empty_intent() -> IntentRecord {
    IntentRecord {
        schema_version: String::from(INTENT_SCHEMA_VERSION),
        id: IntentId(0),
        owner: String::new(),
        objective: String::new(),
        scope_references: Vec::new(),
        limits: IntentLimits::default(),
        success_checks: Vec::new(),
        state: IntentState::Planned,
        linked_mission_ids: Vec::new(),
        linked_attempts: Vec::new(),
        blockers: Vec::new(),
        verified_receipt_ids: Vec::new(),
        completed_steps: Vec::new(),
        pinned_revision: None,
        active_checkpoint: None,
        pending_transition: None,
        state_version: 1,
        created_tick: 0,
        updated_tick: 0,
        last_wake_explanation: None,
    }
}

fn empty_attempt() -> IntentAttempt {
    IntentAttempt {
        attempt_id: 0,
        worker_actor: String::new(),
        mission_id: None,
        state: AttemptState::Active,
        failure_reason: None,
        owned_pids: Vec::new(),
        shared_service_leases: Vec::new(),
        boot_generation: 1,
        started_tick: 0,
        ended_tick: None,
    }
}

fn empty_checkpoint() -> WaitCheckpoint {
    WaitCheckpoint {
        checkpoint_id: 0,
        blocked_step: String::new(),
        dependencies: Vec::new(),
        expected_event: WaitEventKind::BuildComplete,
        verification_predicate: WaitPredicate::for_target(""),
        deadline_tick: 0,
        retry_limit: 0,
        retry_count: 0,
        cancellation_handle: 0,
        resume_policy: ResumePolicy::ResumeWhenAuthorized,
        allow_independent_steps: false,
        backoff_ticks: 0,
        idle_wakeups: 0,
        model_calls_during_wait: 0,
        consumed_event_ids: Vec::new(),
        resolved: false,
        inference_released: true,
        resume_count: 0,
        next_allowed_eval_tick: 0,
        replayed_effects_count: 0,
    }
}

fn empty_lease() -> ServiceLease {
    ServiceLease {
        lease_id: 0,
        intent_id: IntentId(0),
        attempt_id: 0,
        service_name: String::new(),
        charge_minor: 0,
        released: false,
        release_count: 0,
        acquired_tick: 0,
        released_tick: None,
    }
}

fn empty_idem() -> IdempotencyRecord {
    IdempotencyRecord {
        owner: String::new(),
        key: 0,
        fingerprint: 0,
        intent_id: IntentId(0),
    }
}

fn parse_u64(s: &str) -> Result<u64, IntentError> {
    s.parse::<u64>().map_err(|_| IntentError::CodecInvalidField)
}

fn parse_u32(s: &str) -> Result<u32, IntentError> {
    s.parse::<u32>().map_err(|_| IntentError::CodecInvalidField)
}

fn parse_bool(s: &str) -> Result<bool, IntentError> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(IntentError::CodecInvalidField),
    }
}

fn esc(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

fn unesc(raw: &str) -> Result<String, IntentError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                _ => return Err(IntentError::CodecInvalidField),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::intent::NewIntentParams;

    #[test]
    fn transition_table_forbids_terminal_and_invalid_jumps() {
        assert!(IntentState::Planned.can_transition(IntentState::Running));
        assert!(IntentState::Running.can_transition(IntentState::Waiting));
        assert!(IntentState::Running.can_transition(IntentState::Verifying));
        assert!(IntentState::Verifying.can_transition(IntentState::Completed));
        assert!(!IntentState::Planned.can_transition(IntentState::Completed));
        assert!(!IntentState::Suspended.can_transition(IntentState::Completed));
        assert!(!IntentState::Waiting.can_transition(IntentState::Completed));
        for terminal in [
            IntentState::Completed,
            IntentState::Failed,
            IntentState::Cancelled,
        ] {
            for target in [
                IntentState::Planned,
                IntentState::Running,
                IntentState::Waiting,
                IntentState::Suspended,
                IntentState::Verifying,
                IntentState::Completed,
                IntentState::Failed,
                IntentState::Cancelled,
            ] {
                assert!(!terminal.can_transition(target));
            }
        }
    }

    #[test]
    fn codec_roundtrip_and_strict_secret_grant_rejection() {
        let mut store = IntentStore::new();
        let created = store
            .create_intent(NewIntentParams {
                owner: String::from("alice"),
                objective: String::from("Ship release 1.2"),
                scope_references: vec![String::from("/work/app")],
                limits: IntentLimits::default(),
                success_checks: vec![String::from("cargo test passes")],
                idempotency_key: Some(77),
                now_tick: 10,
            })
            .expect("create");
        let _ = store
            .resume_intent(
                created.intent.id,
                "worker-a",
                Some(5),
                Some("rev-1"),
                true,
                20,
            )
            .expect("resume");
        let serialized = serialize_intent_store(&store);
        assert!(serialized.starts_with("schema_version=rustic-intent-v1\n"));
        assert!(!serialized.contains("grant_id"));
        let parsed = parse_intent_store(&serialized).expect("roundtrip");
        assert_eq!(parsed, store);

        for poisoned in [
            format!("{serialized}grant_token=abc123\n"),
            format!("{serialized}[intent]\nid=9\nowner=a\nobjective=sk-live999\n"),
            format!("{serialized}[intent]\nid=9\nowner=a\nobjective=ok\nscope=/vault/keys\n"),
            format!("{serialized}[intent]\nid=9\nowner=a\nobjective=ok\ntier=high\n"),
        ] {
            assert!(
                matches!(
                    parse_intent_store(&poisoned),
                    Err(IntentError::SecretOrGrantForbidden | IntentError::VaultScopeForbidden)
                ),
                "poisoned doc must fail closed: {poisoned}"
            );
        }
    }
}
