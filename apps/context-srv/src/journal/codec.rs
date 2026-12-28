// SPDX-License-Identifier: Apache-2.0
//! Zero-serde deterministic text codec for [`CausalJournal`] (`rustic-causal-journal-v1`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::normalize_workspace_path;

use super::{
    AttestationKind, CAUSAL_JOURNAL_SCHEMA_VERSION, CausalJournal, CommitPhase, EffectClass,
    JournalActionKind, JournalError, JournalOperation, MAX_INPUT_REVISIONS_PER_OP,
    MAX_JOURNAL_GAPS, MAX_JOURNAL_OPERATIONS, MAX_UNINSTRUMENTED_MARKERS, MissingObservationGap,
    ObjectRevRef, UninstrumentedWriteMarker, validate_ident, validate_opt_ident, validate_opt_note,
    validate_required_note, validate_rev_ref, validate_safe_path,
};

/// Zero-serde deterministic text serializer for [`CausalJournal`] (`rustic-causal-journal-v1`).
pub fn serialize_journal(journal: &CausalJournal) -> String {
    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "schema_version={CAUSAL_JOURNAL_SCHEMA_VERSION}");
    let _ = writeln!(out, "capture_enabled={}", journal.capture_enabled);
    let _ = writeln!(out, "next_op_id={}", journal.next_op_id);
    let _ = writeln!(out, "next_gap_id={}", journal.next_gap_id);
    let _ = writeln!(out, "next_marker_id={}", journal.next_marker_id);
    let _ = writeln!(out, "bytes_written={}", journal.bytes_written);
    let _ = writeln!(
        out,
        "skipped_when_disabled={}",
        journal.skipped_when_disabled
    );
    for rev in &journal.revoked_scopes {
        let _ = writeln!(out, "revoked_scope={}", esc(rev));
    }
    for op in &journal.operations {
        let _ = writeln!(out, "[op]");
        let _ = writeln!(out, "op_id={}", op.op_id);
        if let Some(v) = op.intent_id {
            let _ = writeln!(out, "intent_id={v}");
        }
        if let Some(v) = op.mission_id {
            let _ = writeln!(out, "mission_id={v}");
        }
        if let Some(v) = op.attempt_id {
            let _ = writeln!(out, "attempt_id={v}");
        }
        let _ = writeln!(out, "service={}", esc(&op.service));
        let _ = writeln!(out, "actor={}", esc(&op.actor));
        let _ = writeln!(out, "workspace_id={}", esc(&op.workspace_id));
        let _ = writeln!(out, "object_id={}", esc(&op.object_id));
        let _ = writeln!(out, "path={}", esc(&op.path));
        if let Some(ref p) = op.old_path {
            let _ = writeln!(out, "old_path={}", esc(p));
        }
        let _ = writeln!(out, "action_kind={}", op.action_kind.as_str());
        for inp in &op.input_revisions {
            let _ = writeln!(out, "input_rev={}", encode_rev_ref(inp));
        }
        if let Some(ref out_rev) = op.output_revision {
            let _ = writeln!(out, "output_rev={}", encode_rev_ref(out_rev));
        }
        if let Some(ref pre_rev) = op.preimage_revision {
            let _ = writeln!(out, "preimage_rev={}", encode_rev_ref(pre_rev));
        }
        if let Some(ref plan_rev) = op.planned_output_revision {
            let _ = writeln!(out, "planned_rev={}", encode_rev_ref(plan_rev));
        }
        let _ = writeln!(out, "effect_class={}", op.effect_class.as_str());
        if let Some(ref vr) = op.verifier_ref {
            let _ = writeln!(out, "verifier_ref={}", esc(vr));
        }
        if let Some(ref rid) = op.receipt_id {
            let _ = writeln!(out, "receipt_id={}", esc(rid));
        }
        let _ = writeln!(out, "attestation={}", op.attestation.as_str());
        let _ = writeln!(out, "commit_phase={}", op.commit_phase.as_str());
        let _ = writeln!(out, "tick={}", op.tick);
        if let Some(ref ik) = op.idempotency_key {
            let _ = writeln!(out, "idempotency_key={}", esc(ik));
        }
        if let Some(ref n) = op.note {
            let _ = writeln!(out, "note={}", esc(n));
        }
    }
    for g in &journal.gaps {
        let _ = writeln!(out, "[gap]");
        let _ = writeln!(out, "gap_id={}", g.gap_id);
        let _ = writeln!(out, "workspace_id={}", esc(&g.workspace_id));
        let _ = writeln!(out, "path={}", esc(&g.path));
        if let Some(ref o) = g.object_id {
            let _ = writeln!(out, "object_id={}", esc(o));
        }
        if let Some(rid) = g.related_op_id {
            let _ = writeln!(out, "related_op_id={rid}");
        }
        let _ = writeln!(out, "reason={}", esc(&g.reason));
        let _ = writeln!(out, "tick={}", g.tick);
    }
    for m in &journal.uninstrumented_writes {
        let _ = writeln!(out, "[uninstrumented]");
        let _ = writeln!(out, "marker_id={}", m.marker_id);
        let _ = writeln!(out, "workspace_id={}", esc(&m.workspace_id));
        let _ = writeln!(out, "path={}", esc(&m.path));
        if let Some(ref o) = m.object_id {
            let _ = writeln!(out, "object_id={}", esc(o));
        }
        if let Some(ref p) = m.previous_revision {
            let _ = writeln!(out, "previous_rev={}", encode_rev_ref(p));
        }
        if let Some(ref o) = m.observed_revision {
            let _ = writeln!(out, "observed_rev={}", encode_rev_ref(o));
        }
        let _ = writeln!(out, "detail={}", esc(&m.detail));
        let _ = writeln!(out, "tick={}", m.tick);
    }
    out
}

/// Fail-closed zero-serde parser for [`serialize_journal`] output (`rustic-causal-journal-v1`).
pub fn parse_journal(input: &str) -> Result<CausalJournal, JournalError> {
    enum Section {
        Header,
        Op(Box<JournalOperation>),
        Gap(Box<MissingObservationGap>),
        Uninst(Box<UninstrumentedWriteMarker>),
    }

    let mut journal = CausalJournal::new(false);
    let mut saw_version = false;
    let mut section = Section::Header;

    let finish_section = |sec: Section, dst: &mut CausalJournal| -> Result<(), JournalError> {
        match sec {
            Section::Header => Ok(()),
            Section::Op(op) => {
                if op.op_id == 0
                    || op.workspace_id.is_empty()
                    || op.service.is_empty()
                    || op.actor.is_empty()
                    || op.object_id.is_empty()
                    || op.path.is_empty()
                {
                    return Err(JournalError::CodecMalformed);
                }
                if dst.operations.len() >= MAX_JOURNAL_OPERATIONS {
                    return Err(JournalError::StoreFull);
                }
                dst.operations.push(*op);
                Ok(())
            }
            Section::Gap(g) => {
                if g.gap_id == 0 || g.workspace_id.is_empty() || g.path.is_empty() {
                    return Err(JournalError::CodecMalformed);
                }
                if dst.gaps.len() >= MAX_JOURNAL_GAPS {
                    return Err(JournalError::StoreFull);
                }
                dst.gaps.push(*g);
                Ok(())
            }
            Section::Uninst(m) => {
                if m.marker_id == 0 || m.workspace_id.is_empty() || m.path.is_empty() {
                    return Err(JournalError::CodecMalformed);
                }
                if dst.uninstrumented_writes.len() >= MAX_UNINSTRUMENTED_MARKERS {
                    return Err(JournalError::StoreFull);
                }
                dst.uninstrumented_writes.push(*m);
                Ok(())
            }
        }
    };

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "[op]" || line == "[gap]" || line == "[uninstrumented]" {
            finish_section(section, &mut journal)?;
            section = match line {
                "[op]" => Section::Op(Box::new(JournalOperation {
                    op_id: 0,
                    intent_id: None,
                    mission_id: None,
                    attempt_id: None,
                    service: String::new(),
                    actor: String::new(),
                    workspace_id: String::new(),
                    object_id: String::new(),
                    path: String::new(),
                    old_path: None,
                    action_kind: JournalActionKind::DocumentEdit,
                    input_revisions: Vec::new(),
                    output_revision: None,
                    preimage_revision: None,
                    planned_output_revision: None,
                    effect_class: EffectClass::Unknown,
                    verifier_ref: None,
                    receipt_id: None,
                    attestation: AttestationKind::AuthoritativeBoundary,
                    commit_phase: CommitPhase::Prepared,
                    tick: 0,
                    idempotency_key: None,
                    note: None,
                })),
                "[gap]" => Section::Gap(Box::new(MissingObservationGap {
                    gap_id: 0,
                    workspace_id: String::new(),
                    path: String::new(),
                    object_id: None,
                    related_op_id: None,
                    reason: String::new(),
                    tick: 0,
                })),
                _ => Section::Uninst(Box::new(UninstrumentedWriteMarker {
                    marker_id: 0,
                    workspace_id: String::new(),
                    path: String::new(),
                    object_id: None,
                    previous_revision: None,
                    observed_revision: None,
                    detail: String::new(),
                    tick: 0,
                })),
            };
            continue;
        }

        let (key, val) = line.split_once('=').ok_or(JournalError::CodecMalformed)?;
        if is_forbidden_codec_key(key) {
            return Err(JournalError::CodecForbiddenField);
        }

        match &mut section {
            Section::Header => match key {
                "schema_version" => {
                    if val != CAUSAL_JOURNAL_SCHEMA_VERSION {
                        return Err(JournalError::CodecBadVersion);
                    }
                    saw_version = true;
                }
                "capture_enabled" => journal.capture_enabled = parse_bool(val)?,
                "next_op_id" => journal.next_op_id = parse_u64(val)?,
                "next_gap_id" => journal.next_gap_id = parse_u64(val)?,
                "next_marker_id" => journal.next_marker_id = parse_u64(val)?,
                "bytes_written" => journal.bytes_written = parse_u64(val)?,
                "skipped_when_disabled" => journal.skipped_when_disabled = parse_u64(val)?,
                "revoked_scope" => {
                    let s = unesc(val)?;
                    let norm =
                        normalize_workspace_path(&s).map_err(|_| JournalError::CodecMalformed)?;
                    journal.revoked_scopes.insert(norm);
                }
                _ => return Err(JournalError::CodecMalformed),
            },
            Section::Op(op) => match key {
                "op_id" => op.op_id = parse_u64(val)?,
                "intent_id" => op.intent_id = Some(parse_u64(val)?),
                "mission_id" => op.mission_id = Some(parse_u64(val)?),
                "attempt_id" => op.attempt_id = Some(parse_u64(val)?),
                "service" => {
                    op.service = validate_ident(&unesc(val)?, JournalError::InvalidService)?
                }
                "actor" => op.actor = validate_ident(&unesc(val)?, JournalError::InvalidActor)?,
                "workspace_id" => {
                    op.workspace_id =
                        validate_ident(&unesc(val)?, JournalError::InvalidWorkspaceId)?;
                }
                "object_id" => {
                    op.object_id = validate_ident(&unesc(val)?, JournalError::InvalidObjectId)?;
                }
                "path" => op.path = validate_safe_path(&unesc(val)?)?,
                "old_path" => op.old_path = Some(validate_safe_path(&unesc(val)?)?),
                "action_kind" => {
                    op.action_kind =
                        JournalActionKind::parse(val).ok_or(JournalError::CodecMalformed)?;
                }
                "input_rev" => {
                    if op.input_revisions.len() >= MAX_INPUT_REVISIONS_PER_OP {
                        return Err(JournalError::TooManyInputs);
                    }
                    op.input_revisions.push(decode_rev_ref(val)?);
                }
                "output_rev" => op.output_revision = Some(decode_rev_ref(val)?),
                "preimage_rev" => op.preimage_revision = Some(decode_rev_ref(val)?),
                "planned_rev" => op.planned_output_revision = Some(decode_rev_ref(val)?),
                "effect_class" => {
                    op.effect_class =
                        EffectClass::parse(val).ok_or(JournalError::CodecMalformed)?;
                }
                "verifier_ref" => op.verifier_ref = validate_opt_ident(Some(&unesc(val)?))?,
                "receipt_id" => op.receipt_id = validate_opt_ident(Some(&unesc(val)?))?,
                "attestation" => {
                    op.attestation =
                        AttestationKind::parse(val).ok_or(JournalError::CodecMalformed)?;
                }
                "commit_phase" => {
                    op.commit_phase =
                        CommitPhase::parse(val).ok_or(JournalError::CodecMalformed)?;
                }
                "tick" => op.tick = parse_u64(val)?,
                "idempotency_key" => op.idempotency_key = validate_opt_ident(Some(&unesc(val)?))?,
                "note" => op.note = validate_opt_note(Some(&unesc(val)?))?,
                _ => return Err(JournalError::CodecMalformed),
            },
            Section::Gap(g) => match key {
                "gap_id" => g.gap_id = parse_u64(val)?,
                "workspace_id" => {
                    g.workspace_id =
                        validate_ident(&unesc(val)?, JournalError::InvalidWorkspaceId)?;
                }
                "path" => g.path = validate_safe_path(&unesc(val)?)?,
                "object_id" => g.object_id = validate_opt_ident(Some(&unesc(val)?))?,
                "related_op_id" => g.related_op_id = Some(parse_u64(val)?),
                "reason" => g.reason = validate_required_note(&unesc(val)?)?,
                "tick" => g.tick = parse_u64(val)?,
                _ => return Err(JournalError::CodecMalformed),
            },
            Section::Uninst(m) => match key {
                "marker_id" => m.marker_id = parse_u64(val)?,
                "workspace_id" => {
                    m.workspace_id =
                        validate_ident(&unesc(val)?, JournalError::InvalidWorkspaceId)?;
                }
                "path" => m.path = validate_safe_path(&unesc(val)?)?,
                "object_id" => m.object_id = validate_opt_ident(Some(&unesc(val)?))?,
                "previous_rev" => m.previous_revision = Some(decode_rev_ref(val)?),
                "observed_rev" => m.observed_revision = Some(decode_rev_ref(val)?),
                "detail" => m.detail = validate_required_note(&unesc(val)?)?,
                "tick" => m.tick = parse_u64(val)?,
                _ => return Err(JournalError::CodecMalformed),
            },
        }
    }

    finish_section(section, &mut journal)?;
    if !saw_version {
        return Err(JournalError::CodecBadVersion);
    }
    Ok(journal)
}

fn is_forbidden_codec_key(key: &str) -> bool {
    matches!(
        key,
        "grant"
            | "grants"
            | "grant_id"
            | "grant_token"
            | "live_grant"
            | "secret"
            | "token"
            | "password"
            | "payload"
            | "raw_content"
            | "tier"
            | "trust_level"
            | "permission_level"
    )
}

fn encode_rev_ref(rev: &ObjectRevRef) -> String {
    format!(
        "{}|{}|{}|{}",
        esc(&rev.object_id),
        esc(&rev.path),
        rev.revision,
        esc(&rev.content_sha256)
    )
}

fn decode_rev_ref(raw: &str) -> Result<ObjectRevRef, JournalError> {
    let parts: Vec<&str> = raw.split('|').collect();
    if parts.len() != 4 {
        return Err(JournalError::CodecMalformed);
    }
    let rev = ObjectRevRef {
        object_id: unesc(parts[0])?,
        path: unesc(parts[1])?,
        revision: parse_u64(parts[2])?,
        content_sha256: unesc(parts[3])?,
    };
    validate_rev_ref(&rev)
}

fn parse_u64(raw: &str) -> Result<u64, JournalError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| JournalError::CodecMalformed)
}

fn parse_bool(raw: &str) -> Result<bool, JournalError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(JournalError::CodecMalformed),
    }
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '|' => out.push_str("\\p"),
            '=' => out.push_str("\\e"),
            c => out.push(c),
        }
    }
    out
}

fn unesc(s: &str) -> Result<String, JournalError> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('p') => out.push('|'),
                Some('e') => out.push('='),
                _ => return Err(JournalError::CodecMalformed),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}
