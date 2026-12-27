// SPDX-License-Identifier: Apache-2.0
//! Trusted System Prompt compositor IPC opcodes (`36..=38`), event-origin types, and shared-VMO
//! request encoder for `rbus-broker` (must stay in lockstep with
//! `apps/compositor/src/wire/trusted.rs`).

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::RBusError;

use super::{UiCallError, write_str};

/// PR 9 trusted system prompt compositor IPC opcodes (`36..=38`).
pub const UI_OP_TRUSTED_PROMPT_SHOW: u64 = 36;
pub const UI_OP_TRUSTED_PROMPT_POLL: u64 = 37;
pub const UI_OP_TRUSTED_PROMPT_DISMISS: u64 = 38;

/// Event origin flag bits returned in `UI_OP_POLL_EVENT` reply word 4.
pub const EVENT_ORIGIN_FLAG_SYNTHETIC: u64 = 1 << 0;
pub const EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC: u64 = 1 << 1;

/// Flag bits returned in `UI_OP_TRUSTED_PROMPT_POLL` reply word 1.
pub const TRUSTED_PROMPT_FLAG_ACTIVE: u64 = 1 << 0;
pub const TRUSTED_PROMPT_FLAG_ARMED: u64 = 1 << 1;
pub const TRUSTED_PROMPT_FLAG_HAS_DECISION: u64 = 1 << 2;

/// Mandatory anti-clickjacking arming delay enforced by the compositor (800 ms).
pub const TRUSTED_PROMPT_ARMING_DELAY_MS: u64 = 800;
/// Maximum detail lines permitted in one trusted prompt request.
pub const MAX_TRUSTED_PROMPT_DETAILS: usize = 8;

const MAX_PROMPT_TITLE_BYTES: usize = 128;
const MAX_PROMPT_ACTOR_BYTES: usize = 128;
const MAX_PROMPT_SUMMARY_BYTES: usize = 256;
const MAX_PROMPT_DIGEST_BYTES: usize = 64;
const MAX_PROMPT_LABEL_BYTES: usize = 48;
const MAX_PROMPT_REASON_BYTES: usize = 256;
const MAX_PROMPT_DETAIL_BYTES: usize = 160;

/// Event provenance reported by the compositor on `UI_OP_POLL_EVENT`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum UiInputOrigin {
    #[default]
    Hardware = 0,
    Synthetic = 1,
}

impl UiInputOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Synthetic => "synthetic",
        }
    }
}

/// Decodes `(origin, synthetic_admin)` from `UI_OP_POLL_EVENT` reply word 4.
pub fn decode_event_origin_flags(word: u64) -> Result<(UiInputOrigin, bool), UiCallError> {
    let known = EVENT_ORIGIN_FLAG_SYNTHETIC | EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC;
    if (word & !known) != 0 {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    if (word & EVENT_ORIGIN_FLAG_SYNTHETIC) == 0 {
        if (word & EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC) != 0 {
            return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
        }
        Ok((UiInputOrigin::Hardware, false))
    } else {
        Ok((
            UiInputOrigin::Synthetic,
            (word & EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC) != 0,
        ))
    }
}

/// Wire-portable request specification for `UI_OP_TRUSTED_PROMPT_SHOW`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiTrustedPromptRequest {
    pub prompt_id: u64,
    pub kind: u8,
    pub title: String,
    pub actor: String,
    pub action_summary: String,
    pub detail_lines: Vec<String>,
    pub agent_reason: Option<String>,
    pub digest_short: String,
    pub allow_label: String,
    pub deny_label: String,
    pub created_ms: u64,
}

/// Result returned by `UI_OP_TRUSTED_PROMPT_SHOW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiTrustedPromptShown {
    pub prompt_id: u64,
    pub created_ms: u64,
    pub blits: u64,
}

/// Result returned by `UI_OP_TRUSTED_PROMPT_POLL`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UiTrustedPromptPoll {
    pub active: bool,
    pub active_prompt_id: u64,
    pub armed: bool,
    pub remaining_arming_ms: u64,
    pub has_decision: bool,
    pub decision_prompt_id: u64,
    pub decision_code: u8,
}

impl UiTrustedPromptPoll {
    /// Returns `"none"`, `"approved"`, `"denied"`, or `"dismissed"`.
    pub const fn decision_str(self) -> &'static str {
        if !self.has_decision {
            return "none";
        }
        match self.decision_code {
            1 => "approved",
            2 => "denied",
            3 => "dismissed",
            _ => "none",
        }
    }
}

/// Result returned by `UI_OP_TRUSTED_PROMPT_DISMISS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiTrustedPromptDismissed {
    pub dismissed: bool,
    pub prompt_id: u64,
    pub blits: u64,
}

/// Parses trusted prompt kind string (`"approval" | "pairing" | "permission"`).
pub fn parse_trusted_prompt_kind(raw: &str) -> Option<u8> {
    if raw.eq_ignore_ascii_case("approval") {
        Some(0)
    } else if raw.eq_ignore_ascii_case("pairing") {
        Some(1)
    } else if raw.eq_ignore_ascii_case("permission") {
        Some(2)
    } else {
        None
    }
}

/// Encodes [`UiTrustedPromptRequest`] into the exact binary VMO payload expected by
/// `apps/compositor/src/wire/trusted.rs::decode_trusted_prompt_request`.
pub fn encode_trusted_prompt_payload(req: &UiTrustedPromptRequest) -> Result<Vec<u8>, UiCallError> {
    if req.kind > 2 || req.title.is_empty() || req.actor.is_empty() || req.action_summary.is_empty()
    {
        return Err(UiCallError::new(
            RBusError::Invalid,
            "invalid_trusted_prompt",
        ));
    }
    if req.detail_lines.len() > MAX_TRUSTED_PROMPT_DETAILS {
        return Err(UiCallError::new(
            RBusError::TooLarge,
            "too_many_detail_lines",
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&req.prompt_id.to_le_bytes());
    out.push(req.kind);
    out.extend_from_slice(&req.created_ms.to_le_bytes());
    write_str(&mut out, &req.title, MAX_PROMPT_TITLE_BYTES)?;
    write_str(&mut out, &req.actor, MAX_PROMPT_ACTOR_BYTES)?;
    write_str(&mut out, &req.action_summary, MAX_PROMPT_SUMMARY_BYTES)?;
    write_str(&mut out, &req.digest_short, MAX_PROMPT_DIGEST_BYTES)?;
    write_str(&mut out, &req.allow_label, MAX_PROMPT_LABEL_BYTES)?;
    write_str(&mut out, &req.deny_label, MAX_PROMPT_LABEL_BYTES)?;
    match req.agent_reason.as_deref() {
        Some(reason) => {
            out.push(1);
            write_str(&mut out, reason, MAX_PROMPT_REASON_BYTES)?;
        }
        None => out.push(0),
    }
    out.push(req.detail_lines.len() as u8);
    for line in &req.detail_lines {
        write_str(&mut out, line, MAX_PROMPT_DETAIL_BYTES)?;
    }
    Ok(out)
}

/// Decodes a 64-byte `UI_OP_TRUSTED_PROMPT_POLL` reply into [`UiTrustedPromptPoll`].
pub fn decode_trusted_prompt_poll_reply(
    reply: [u64; 8],
) -> Result<UiTrustedPromptPoll, UiCallError> {
    let flags = reply[1];
    let known =
        TRUSTED_PROMPT_FLAG_ACTIVE | TRUSTED_PROMPT_FLAG_ARMED | TRUSTED_PROMPT_FLAG_HAS_DECISION;
    if (flags & !known) != 0 {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    let decision_code =
        u8::try_from(reply[5]).map_err(|_| UiCallError::new(RBusError::Io, "ipc_protocol"))?;
    let has_decision = (flags & TRUSTED_PROMPT_FLAG_HAS_DECISION) != 0;
    if has_decision && !(1..=3).contains(&decision_code) {
        return Err(UiCallError::new(RBusError::Io, "ipc_protocol"));
    }
    Ok(UiTrustedPromptPoll {
        active: (flags & TRUSTED_PROMPT_FLAG_ACTIVE) != 0,
        active_prompt_id: reply[2],
        armed: (flags & TRUSTED_PROMPT_FLAG_ARMED) != 0,
        remaining_arming_ms: reply[3],
        has_decision,
        decision_prompt_id: reply[4],
        decision_code,
    })
}
