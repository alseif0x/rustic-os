// SPDX-License-Identifier: Apache-2.0
//! Deterministic zero-`serde` text persistence (`serialize_inbox` / `parse_inbox`) for
//! [`DecisionInbox`] (`rustic-decision-inbox-v1`).
//!
//! Persists pending/terminal decision state, choices, groups, and idempotent `delivery_count`
//! while NEVER persisting live authority (`authority_live` always reloads as `false` until
//! explicitly re-validated after reboot). Fails closed on malformed lines, bad schema,
//! coarse tiers, `/vault` paths, or violated structural invariants.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rbus::SubjectId;

use super::{
    AllowedResponder, CancelBehavior, DECISION_INBOX_SCHEMA, DecisionChoice, DecisionError,
    DecisionGroup, DecisionInbox, DecisionRequest, DecisionResolution, DecisionRiskLevel,
    DecisionRoute, DecisionState, GROUPED_NEVER_MERGES_GRANTS, MAX_DECISION_CHOICES,
    MAX_DECISION_GROUPS, MAX_DECISION_REQUESTS, MAX_INBOX_PERSIST_BYTES,
    RECOMMENDATION_GRANTS_AUTHORITY, clean_redacted_text, clean_text, format_digest_hex,
    validate_resource_ref,
};

fn escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '|' => out.push_str("\\p"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape(raw: &str, line: usize) -> Result<String, DecisionError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('p') => out.push('|'),
                _ => {
                    return Err(DecisionError::ParseError {
                        line,
                        detail: String::from("invalid escape sequence"),
                    });
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_hex32(raw: &str, line: usize) -> Result<[u8; 32], DecisionError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(DecisionError::ParseError {
            line,
            detail: String::from("content_digest must be 64 hex chars"),
        });
    }
    let mut out = [0u8; 32];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| DecisionError::ParseError {
            line,
            detail: String::from("non-hex byte in content_digest"),
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| DecisionError::ParseError {
            line,
            detail: String::from("non-hex byte in content_digest"),
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_bool(raw: &str, line: usize) -> Result<bool, DecisionError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(DecisionError::ParseError {
            line,
            detail: String::from("expected true or false"),
        }),
    }
}

fn parse_u64(raw: &str, line: usize) -> Result<u64, DecisionError> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| DecisionError::ParseError {
            line,
            detail: String::from("invalid u64"),
        })
}

fn parse_subject(raw: &str, line: usize) -> Result<SubjectId, DecisionError> {
    let (bg, pid) = raw
        .trim()
        .split_once(':')
        .ok_or_else(|| DecisionError::ParseError {
            line,
            detail: String::from("expected boot_gen:pid"),
        })?;
    let boot_gen = parse_u64(bg, line)?;
    let pid_num = parse_u64(pid, line)?;
    if pid_num == 0 {
        return Err(DecisionError::ParseError {
            line,
            detail: String::from("subject pid must be non-zero"),
        });
    }
    Ok(SubjectId::new(boot_gen, pid_num))
}

/// Serializes [`DecisionInbox`] into deterministic, secret-redacted `rustic-decision-inbox-v1`
/// text. Never persists live authority tokens or secrets.
pub fn serialize_inbox(inbox: &DecisionInbox) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "format={DECISION_INBOX_SCHEMA}");
    let _ = writeln!(out, "next_request_id={}", inbox.next_request_id);
    let _ = writeln!(
        out,
        "recommendation_grants_authority={RECOMMENDATION_GRANTS_AUTHORITY}"
    );
    let _ = writeln!(
        out,
        "grouped_never_merges_grants={GROUPED_NEVER_MERGES_GRANTS}"
    );

    for group in inbox.groups.values() {
        let _ = writeln!(out, "\n[group {}]", escape(&group.group_id));
        let _ = writeln!(out, "title={}", escape(&clean_redacted_text(&group.title)));
        if let Some(mid) = group.mission_id {
            let _ = writeln!(out, "mission_id={mid}");
        }
        let ids: Vec<String> = group.request_ids.iter().map(|id| format!("{id}")).collect();
        let _ = writeln!(out, "request_ids={}", ids.join(","));
        let _ = writeln!(
            out,
            "grouped_never_merges_grants={GROUPED_NEVER_MERGES_GRANTS}"
        );
    }

    for req in &inbox.requests {
        let _ = writeln!(out, "\n[request {}]", req.request_id);
        let _ = writeln!(out, "schema_version={}", req.schema_version);
        let _ = writeln!(
            out,
            "origin_subject={}:{}",
            req.origin_subject.boot_gen, req.origin_subject.pid
        );
        let _ = writeln!(out, "title={}", escape(&clean_redacted_text(&req.title)));
        let _ = writeln!(
            out,
            "summary={}",
            escape(&clean_redacted_text(&req.summary))
        );
        let _ = writeln!(out, "risk_level={}", req.risk_level.as_str());
        let _ = writeln!(out, "route={}", req.route.as_str());
        let _ = writeln!(out, "created_tick={}", req.created_tick);
        let _ = writeln!(out, "deadline_tick={}", req.deadline_tick);
        let _ = writeln!(out, "cancel_behavior={}", req.cancel_behavior.as_str());
        let _ = writeln!(out, "revision_pin={}", escape(&req.revision_pin));
        let _ = writeln!(out, "content_digest={}", req.content_digest_hex);
        let _ = writeln!(
            out,
            "recommendation_grants_authority={RECOMMENDATION_GRANTS_AUTHORITY}"
        );
        let _ = writeln!(out, "delivery_count={}", req.delivery_count);
        let _ = writeln!(out, "executed_actions={}", req.executed_actions);
        if let Some(ref gid) = req.group_id {
            let _ = writeln!(out, "group_id={}", escape(gid));
        }
        if let Some(ref dk) = req.dedup_key {
            let _ = writeln!(out, "dedup_key={}", escape(dk));
        }
        for ev in &req.evidence_refs {
            let _ = writeln!(out, "evidence={}", escape(&clean_redacted_text(ev)));
        }
        for res in &req.affected_resources {
            let _ = writeln!(out, "resource={}", escape(res));
        }
        for wid in &req.blocked_work_ids {
            let _ = writeln!(out, "blocked_work={}", escape(wid));
        }
        for ar in &req.allowed_responders {
            let _ = writeln!(out, "allowed_responder={}", escape(&ar.encode_token()));
        }
        match &req.state {
            DecisionState::Pending => {
                let _ = writeln!(out, "state=pending");
            }
            DecisionState::Deferred { until_tick } => {
                let _ = writeln!(out, "state=deferred");
                let _ = writeln!(out, "defer_until_tick={until_tick}");
            }
            DecisionState::Escalated { to_route, reason } => {
                let _ = writeln!(out, "state=escalated");
                let _ = writeln!(out, "escalated_route={}", to_route.as_str());
                let _ = writeln!(
                    out,
                    "escalated_reason={}",
                    escape(&clean_redacted_text(reason))
                );
            }
            DecisionState::Resolved => {
                let _ = writeln!(out, "state=resolved");
            }
            DecisionState::Cancelled => {
                let _ = writeln!(out, "state=cancelled");
            }
            DecisionState::Expired => {
                let _ = writeln!(out, "state=expired");
            }
            DecisionState::Invalidated => {
                let _ = writeln!(out, "state=invalidated");
            }
        }
        if let Some(ref res) = req.resolution {
            let _ = writeln!(out, "res_choice_id={}", escape(&res.winning_choice_id));
            let _ = writeln!(out, "res_responder_id={}", escape(&res.responder_id));
            let _ = writeln!(
                out,
                "res_responder_subject={}:{}",
                res.responder_subject.boot_gen, res.responder_subject.pid
            );
            let _ = writeln!(out, "res_tick={}", res.resolved_tick);
            let _ = writeln!(out, "res_hardware_confirmed={}", res.hardware_confirmed);
            if let Some(ref c) = res.comment {
                let _ = writeln!(out, "res_comment={}", escape(&clean_redacted_text(c)));
            }
        }
        for ch in &req.choices {
            let _ = writeln!(
                out,
                "choice={}|{}|{}|{}|{}",
                escape(&ch.choice_id),
                escape(&clean_redacted_text(&ch.label)),
                escape(&clean_redacted_text(&ch.consequences)),
                ch.is_recommended,
                ch.requires_human_only
            );
        }
    }
    out
}

enum Section {
    Header,
    Group(DecisionGroup),
    Request(Box<RequestDraft>),
}

struct RequestDraft {
    request_id: u64,
    schema_version: Option<String>,
    origin_subject: Option<SubjectId>,
    title: Option<String>,
    summary: Option<String>,
    choices: Vec<DecisionChoice>,
    evidence_refs: Vec<String>,
    affected_resources: Vec<String>,
    blocked_work_ids: Vec<String>,
    risk_level: Option<DecisionRiskLevel>,
    route: Option<DecisionRoute>,
    created_tick: Option<u64>,
    deadline_tick: Option<u64>,
    allowed_responders: Vec<AllowedResponder>,
    cancel_behavior: Option<CancelBehavior>,
    revision_pin: Option<String>,
    content_digest: Option<[u8; 32]>,
    group_id: Option<String>,
    dedup_key: Option<String>,
    state_tag: Option<String>,
    defer_until_tick: Option<u64>,
    escalated_route: Option<DecisionRoute>,
    escalated_reason: Option<String>,
    delivery_count: u64,
    executed_actions: u64,
    res_choice_id: Option<String>,
    res_responder_id: Option<String>,
    res_responder_subject: Option<SubjectId>,
    res_tick: Option<u64>,
    res_hardware_confirmed: bool,
    res_comment: Option<String>,
}

impl RequestDraft {
    fn new(request_id: u64) -> Self {
        Self {
            request_id,
            schema_version: None,
            origin_subject: None,
            title: None,
            summary: None,
            choices: Vec::new(),
            evidence_refs: Vec::new(),
            affected_resources: Vec::new(),
            blocked_work_ids: Vec::new(),
            risk_level: None,
            route: None,
            created_tick: None,
            deadline_tick: None,
            allowed_responders: Vec::new(),
            cancel_behavior: None,
            revision_pin: None,
            content_digest: None,
            group_id: None,
            dedup_key: None,
            state_tag: None,
            defer_until_tick: None,
            escalated_route: None,
            escalated_reason: None,
            delivery_count: 0,
            executed_actions: 0,
            res_choice_id: None,
            res_responder_id: None,
            res_responder_subject: None,
            res_tick: None,
            res_hardware_confirmed: false,
            res_comment: None,
        }
    }

    fn finish(self, line: usize) -> Result<DecisionRequest, DecisionError> {
        let missing = |f: &str| DecisionError::ParseError {
            line,
            detail: format!("missing required field '{f}'"),
        };
        let schema_version = self
            .schema_version
            .ok_or_else(|| missing("schema_version"))?;
        if schema_version != DECISION_INBOX_SCHEMA {
            return Err(DecisionError::BadSchemaVersion);
        }
        if self.choices.len() < 2 {
            return Err(DecisionError::TooFewChoices);
        }
        if self.choices.len() > MAX_DECISION_CHOICES {
            return Err(DecisionError::TooManyChoices);
        }
        let created_tick = self.created_tick.ok_or_else(|| missing("created_tick"))?;
        let deadline_tick = self.deadline_tick.ok_or_else(|| missing("deadline_tick"))?;
        if deadline_tick <= created_tick {
            return Err(DecisionError::InvalidDeadline);
        }
        let content_digest = self
            .content_digest
            .ok_or_else(|| missing("content_digest"))?;
        let state_tag = self.state_tag.as_deref().ok_or_else(|| missing("state"))?;
        let state = match state_tag {
            "pending" => DecisionState::Pending,
            "deferred" => DecisionState::Deferred {
                until_tick: self
                    .defer_until_tick
                    .ok_or_else(|| missing("defer_until_tick"))?,
            },
            "escalated" => DecisionState::Escalated {
                to_route: self
                    .escalated_route
                    .ok_or_else(|| missing("escalated_route"))?,
                reason: self.escalated_reason.unwrap_or_default(),
            },
            "resolved" => DecisionState::Resolved,
            "cancelled" => DecisionState::Cancelled,
            "expired" => DecisionState::Expired,
            "invalidated" => DecisionState::Invalidated,
            _ => {
                return Err(DecisionError::ParseError {
                    line,
                    detail: format!("unknown state '{state_tag}'"),
                });
            }
        };
        let resolution = if state == DecisionState::Resolved {
            Some(DecisionResolution {
                winning_choice_id: self.res_choice_id.ok_or_else(|| missing("res_choice_id"))?,
                responder_id: self
                    .res_responder_id
                    .ok_or_else(|| missing("res_responder_id"))?,
                responder_subject: self
                    .res_responder_subject
                    .ok_or_else(|| missing("res_responder_subject"))?,
                resolved_tick: self.res_tick.ok_or_else(|| missing("res_tick"))?,
                hardware_confirmed: self.res_hardware_confirmed,
                comment: self.res_comment,
                recommendation_grants_authority: RECOMMENDATION_GRANTS_AUTHORITY,
            })
        } else {
            None
        };
        Ok(DecisionRequest {
            schema_version,
            request_id: self.request_id,
            origin_subject: self
                .origin_subject
                .ok_or_else(|| missing("origin_subject"))?,
            title: self.title.ok_or_else(|| missing("title"))?,
            summary: self.summary.ok_or_else(|| missing("summary"))?,
            choices: self.choices,
            evidence_refs: self.evidence_refs,
            affected_resources: self.affected_resources,
            blocked_work_ids: self.blocked_work_ids,
            risk_level: self.risk_level.ok_or_else(|| missing("risk_level"))?,
            route: self.route.ok_or_else(|| missing("route"))?,
            created_tick,
            deadline_tick,
            allowed_responders: self.allowed_responders,
            cancel_behavior: self
                .cancel_behavior
                .ok_or_else(|| missing("cancel_behavior"))?,
            revision_pin: self.revision_pin.ok_or_else(|| missing("revision_pin"))?,
            content_digest,
            content_digest_hex: format_digest_hex(&content_digest),
            group_id: self.group_id,
            dedup_key: self.dedup_key,
            state,
            resolution,
            recommendation_grants_authority: RECOMMENDATION_GRANTS_AUTHORITY,
            delivery_count: self.delivery_count.min(1),
            executed_actions: self.executed_actions.min(1),
            // Structural ADR-0002 guarantee: reloaded requests start with zero live authority.
            authority_live: false,
        })
    }
}

fn finish_section(
    section: Section,
    requests: &mut Vec<DecisionRequest>,
    groups: &mut BTreeMap<String, DecisionGroup>,
    line: usize,
) -> Result<(), DecisionError> {
    match section {
        Section::Header => Ok(()),
        Section::Group(g) => {
            if groups.len() >= MAX_DECISION_GROUPS {
                return Err(DecisionError::GroupLimitExceeded);
            }
            groups.insert(g.group_id.clone(), g);
            Ok(())
        }
        Section::Request(draft) => {
            if requests.len() >= MAX_DECISION_REQUESTS {
                return Err(DecisionError::InboxFull);
            }
            requests.push(draft.finish(line)?);
            Ok(())
        }
    }
}

/// Parses a serialized `rustic-decision-inbox-v1` document fail-closed.
///
/// Always loads with `authority_live == false` across all requests (`ADR-0002`: zero
/// revived authority on reload; call [`DecisionInbox::reconcile_after_reboot`] next).
pub fn parse_inbox(raw: &str) -> Result<DecisionInbox, DecisionError> {
    if raw.len() > MAX_INBOX_PERSIST_BYTES {
        return Err(DecisionError::PersistTooLarge);
    }
    let mut format_ok = false;
    let mut next_request_id = 1u64;
    let mut requests = Vec::new();
    let mut groups = BTreeMap::new();
    let mut section = Section::Header;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            finish_section(section, &mut requests, &mut groups, line_no)?;
            let inner = &trimmed[1..trimmed.len() - 1];
            if let Some(gid_raw) = inner.strip_prefix("group ") {
                let gid = clean_text(&unescape(gid_raw, line_no)?);
                if gid.is_empty() {
                    return Err(DecisionError::ParseError {
                        line: line_no,
                        detail: String::from("empty group id"),
                    });
                }
                section = Section::Group(DecisionGroup {
                    group_id: gid,
                    title: String::new(),
                    mission_id: None,
                    request_ids: Vec::new(),
                    grouped_never_merges_grants: GROUPED_NEVER_MERGES_GRANTS,
                });
            } else if let Some(rid_raw) = inner.strip_prefix("request ") {
                let rid = parse_u64(rid_raw, line_no)?;
                if rid == 0 {
                    return Err(DecisionError::ParseError {
                        line: line_no,
                        detail: String::from("request_id must be non-zero"),
                    });
                }
                section = Section::Request(Box::new(RequestDraft::new(rid)));
            } else {
                return Err(DecisionError::ParseError {
                    line: line_no,
                    detail: String::from("unknown section header"),
                });
            }
            continue;
        }

        let Some((key, val)) = trimmed.split_once('=') else {
            return Err(DecisionError::ParseError {
                line: line_no,
                detail: String::from("expected key=value"),
            });
        };
        let key = key.trim();
        match &mut section {
            Section::Header => match key {
                "format" => {
                    if val.trim() != DECISION_INBOX_SCHEMA {
                        return Err(DecisionError::BadSchemaVersion);
                    }
                    format_ok = true;
                }
                "next_request_id" => next_request_id = parse_u64(val, line_no)?.max(1),
                "recommendation_grants_authority" => {
                    if parse_bool(val, line_no)? {
                        return Err(DecisionError::RecommendationCannotGrantAuthority);
                    }
                }
                "grouped_never_merges_grants" => {
                    if !parse_bool(val, line_no)? {
                        return Err(DecisionError::BulkGrantMergeForbidden);
                    }
                }
                _ => {
                    return Err(DecisionError::ParseError {
                        line: line_no,
                        detail: format!("unknown header key '{key}'"),
                    });
                }
            },
            Section::Group(g) => match key {
                "title" => g.title = clean_text(&unescape(val, line_no)?),
                "mission_id" => g.mission_id = Some(parse_u64(val, line_no)?),
                "request_ids" => {
                    for tok in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        g.request_ids.push(parse_u64(tok, line_no)?);
                    }
                }
                "grouped_never_merges_grants" => {
                    if !parse_bool(val, line_no)? {
                        return Err(DecisionError::BulkGrantMergeForbidden);
                    }
                }
                _ => {
                    return Err(DecisionError::ParseError {
                        line: line_no,
                        detail: format!("unknown group key '{key}'"),
                    });
                }
            },
            Section::Request(d) => match key {
                "schema_version" => d.schema_version = Some(String::from(val.trim())),
                "origin_subject" => d.origin_subject = Some(parse_subject(val, line_no)?),
                "title" => d.title = Some(clean_text(&unescape(val, line_no)?)),
                "summary" => d.summary = Some(clean_text(&unescape(val, line_no)?)),
                "risk_level" => {
                    d.risk_level = Some(DecisionRiskLevel::parse(val).ok_or_else(|| {
                        DecisionError::ParseError {
                            line: line_no,
                            detail: String::from("invalid risk_level"),
                        }
                    })?);
                }
                "route" => {
                    d.route = Some(DecisionRoute::parse(val).ok_or_else(|| {
                        DecisionError::ParseError {
                            line: line_no,
                            detail: String::from("invalid route"),
                        }
                    })?);
                }
                "created_tick" => d.created_tick = Some(parse_u64(val, line_no)?),
                "deadline_tick" => d.deadline_tick = Some(parse_u64(val, line_no)?),
                "cancel_behavior" => {
                    d.cancel_behavior = Some(CancelBehavior::parse(val).ok_or_else(|| {
                        DecisionError::ParseError {
                            line: line_no,
                            detail: String::from("invalid cancel_behavior"),
                        }
                    })?);
                }
                "revision_pin" => d.revision_pin = Some(clean_text(&unescape(val, line_no)?)),
                "content_digest" => d.content_digest = Some(parse_hex32(val, line_no)?),
                "recommendation_grants_authority" => {
                    if parse_bool(val, line_no)? {
                        return Err(DecisionError::RecommendationCannotGrantAuthority);
                    }
                }
                "delivery_count" => d.delivery_count = parse_u64(val, line_no)?,
                "executed_actions" => d.executed_actions = parse_u64(val, line_no)?,
                "group_id" => d.group_id = Some(clean_text(&unescape(val, line_no)?)),
                "dedup_key" => d.dedup_key = Some(clean_text(&unescape(val, line_no)?)),
                "evidence" => d.evidence_refs.push(clean_text(&unescape(val, line_no)?)),
                "resource" => {
                    let unescaped = unescape(val, line_no)?;
                    d.affected_resources
                        .push(validate_resource_ref(&unescaped)?);
                }
                "blocked_work" => d
                    .blocked_work_ids
                    .push(clean_text(&unescape(val, line_no)?)),
                "allowed_responder" => {
                    let tok = unescape(val, line_no)?;
                    let parsed = AllowedResponder::parse_token(&tok).ok_or_else(|| {
                        DecisionError::ParseError {
                            line: line_no,
                            detail: String::from("invalid allowed_responder"),
                        }
                    })?;
                    d.allowed_responders.push(parsed);
                }
                "state" => d.state_tag = Some(String::from(val.trim())),
                "defer_until_tick" => d.defer_until_tick = Some(parse_u64(val, line_no)?),
                "escalated_route" => {
                    d.escalated_route = Some(DecisionRoute::parse(val).ok_or_else(|| {
                        DecisionError::ParseError {
                            line: line_no,
                            detail: String::from("invalid escalated_route"),
                        }
                    })?);
                }
                "escalated_reason" => {
                    d.escalated_reason = Some(clean_text(&unescape(val, line_no)?));
                }
                "res_choice_id" => d.res_choice_id = Some(clean_text(&unescape(val, line_no)?)),
                "res_responder_id" => {
                    d.res_responder_id = Some(clean_text(&unescape(val, line_no)?));
                }
                "res_responder_subject" => {
                    d.res_responder_subject = Some(parse_subject(val, line_no)?);
                }
                "res_tick" => d.res_tick = Some(parse_u64(val, line_no)?),
                "res_hardware_confirmed" => d.res_hardware_confirmed = parse_bool(val, line_no)?,
                "res_comment" => d.res_comment = Some(clean_text(&unescape(val, line_no)?)),
                "choice" => {
                    let parts: Vec<&str> = val.split('|').collect();
                    if parts.len() != 5 {
                        return Err(DecisionError::ParseError {
                            line: line_no,
                            detail: String::from("choice requires 5 pipe-delimited fields"),
                        });
                    }
                    let cid = clean_text(&unescape(parts[0], line_no)?);
                    if d.choices.iter().any(|c| c.choice_id == cid) {
                        return Err(DecisionError::DuplicateChoiceId { choice_id: cid });
                    }
                    d.choices.push(DecisionChoice {
                        choice_id: cid,
                        label: clean_text(&unescape(parts[1], line_no)?),
                        consequences: clean_text(&unescape(parts[2], line_no)?),
                        is_recommended: parse_bool(parts[3], line_no)?,
                        requires_human_only: parse_bool(parts[4], line_no)?,
                    });
                }
                _ => {
                    return Err(DecisionError::ParseError {
                        line: line_no,
                        detail: format!("unknown request key '{key}'"),
                    });
                }
            },
        }
    }

    finish_section(section, &mut requests, &mut groups, raw.lines().count() + 1)?;
    if !format_ok {
        return Err(DecisionError::BadSchemaVersion);
    }
    let max_seen = requests.iter().map(|r| r.request_id).max().unwrap_or(0);
    Ok(DecisionInbox {
        next_request_id: next_request_id.max(max_seen.saturating_add(1)),
        requests,
        groups,
    })
}
