// SPDX-License-Identifier: Apache-2.0
//! Trusted System Prompt compositor IPC opcodes (`36..=38`), event-origin wire flags,
//! and bounded shared-VMO request codecs (lockstep with `apps/rbus-broker/src/ui_client/trusted.rs`).

use alloc::string::String;
use alloc::vec::Vec;

use rustic_ui::{
    InputOrigin, TRUSTED_PROMPT_MAX_DETAIL_LINES, TrustedPromptDecision, TrustedPromptKind,
    TrustedPromptRequest,
};

use super::{Reader, Reply, UI_STATUS_BOUNDS, UI_STATUS_INVALID, UI_STATUS_OK, write_str};

/// PR 9 trusted system prompt IPC opcodes (`36..=38`).
pub const UI_OP_TRUSTED_PROMPT_SHOW: u64 = 36;
pub const UI_OP_TRUSTED_PROMPT_POLL: u64 = 37;
pub const UI_OP_TRUSTED_PROMPT_DISMISS: u64 = 38;

/// Event origin flag bits packed into word 4 (`w4`) of `UI_OP_POLL_EVENT` replies.
///
/// Bit 0 matches [`InputOrigin`] (`0 = Hardware`, `1 = Synthetic`), preserving full wire
/// compatibility with legacy replies where `w4 == 0`.
pub const EVENT_ORIGIN_FLAG_SYNTHETIC: u64 = 1 << 0;
/// Set alongside [`EVENT_ORIGIN_FLAG_SYNTHETIC`] when a `ui.action` originated from a
/// broker-verified administrator caller (used by Agent Guard to allow admin shell automation
/// while rejecting non-admin synthetic clicks).
pub const EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC: u64 = 1 << 1;

/// Flag bits packed into word 1 (`w1`) of `UI_OP_TRUSTED_PROMPT_POLL` replies.
pub const TRUSTED_PROMPT_FLAG_ACTIVE: u64 = 1 << 0;
pub const TRUSTED_PROMPT_FLAG_ARMED: u64 = 1 << 1;
pub const TRUSTED_PROMPT_FLAG_HAS_DECISION: u64 = 1 << 2;

const MAX_PROMPT_TITLE_BYTES: usize = 128;
const MAX_PROMPT_ACTOR_BYTES: usize = 128;
const MAX_PROMPT_SUMMARY_BYTES: usize = 256;
const MAX_PROMPT_DIGEST_BYTES: usize = 64;
const MAX_PROMPT_LABEL_BYTES: usize = 48;
const MAX_PROMPT_REASON_BYTES: usize = 256;
const MAX_PROMPT_DETAIL_BYTES: usize = 160;

/// Packs `(origin, admin_synthetic)` into the `w4` event-origin bitfield of `UI_OP_POLL_EVENT`.
pub const fn pack_event_origin_flags(origin: InputOrigin, admin_synthetic: bool) -> u64 {
    match origin {
        InputOrigin::Hardware => 0,
        InputOrigin::Synthetic => {
            EVENT_ORIGIN_FLAG_SYNTHETIC
                | if admin_synthetic {
                    EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC
                } else {
                    0
                }
        }
    }
}

/// Builds an `OK` reply for `UI_OP_TRUSTED_PROMPT_SHOW`.
pub const fn reply_trusted_prompt_shown(prompt_id: u64, created_ms: u64, blits: u64) -> Reply {
    Reply {
        status: UI_STATUS_OK,
        w1: prompt_id,
        w2: created_ms,
        w3: blits,
        w4: 0,
        w5: 0,
        w6: 0,
    }
}

/// Builds an `OK` reply for `UI_OP_TRUSTED_PROMPT_POLL`.
pub const fn reply_trusted_prompt_poll(
    active: bool,
    active_prompt_id: u64,
    armed: bool,
    remaining_arming_ms: u64,
    decision: Option<(u64, TrustedPromptDecision)>,
) -> Reply {
    let mut flags = 0u64;
    if active {
        flags |= TRUSTED_PROMPT_FLAG_ACTIVE;
    }
    if active && armed {
        flags |= TRUSTED_PROMPT_FLAG_ARMED;
    }
    let (dec_id, dec_code) = match decision {
        Some((id, dec)) => {
            flags |= TRUSTED_PROMPT_FLAG_HAS_DECISION;
            (id, dec as u64)
        }
        None => (0, 0),
    };
    Reply {
        status: UI_STATUS_OK,
        w1: flags,
        w2: active_prompt_id,
        w3: remaining_arming_ms,
        w4: dec_id,
        w5: dec_code,
        w6: 0,
    }
}

/// Builds an `OK` reply for `UI_OP_TRUSTED_PROMPT_DISMISS`.
pub const fn reply_trusted_prompt_dismissed(dismissed: bool, prompt_id: u64, blits: u64) -> Reply {
    Reply {
        status: UI_STATUS_OK,
        w1: dismissed as u64,
        w2: prompt_id,
        w3: blits,
        w4: 0,
        w5: 0,
        w6: 0,
    }
}

/// Encodes a [`TrustedPromptRequest`] into the bounded binary VMO payload for
/// `UI_OP_TRUSTED_PROMPT_SHOW`.
pub fn encode_trusted_prompt_request(req: &TrustedPromptRequest) -> Result<Vec<u8>, u64> {
    if req.detail_lines.len() > TRUSTED_PROMPT_MAX_DETAIL_LINES {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&req.prompt_id.to_le_bytes());
    out.push(req.kind as u8);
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

/// Decodes a `UI_OP_TRUSTED_PROMPT_SHOW` binary VMO payload into a [`TrustedPromptRequest`].
pub fn decode_trusted_prompt_request(bytes: &[u8]) -> Result<TrustedPromptRequest, u64> {
    let mut r = Reader::new(bytes);
    let prompt_id = read_u64(&mut r)?;
    let kind_raw = r.read_u8()?;
    let kind = TrustedPromptKind::from_u8(kind_raw).ok_or(UI_STATUS_INVALID)?;
    let created_ms = read_u64(&mut r)?;
    let title = r.read_str(MAX_PROMPT_TITLE_BYTES)?;
    let actor = r.read_str(MAX_PROMPT_ACTOR_BYTES)?;
    let action_summary = r.read_str(MAX_PROMPT_SUMMARY_BYTES)?;
    if title.is_empty() || actor.is_empty() || action_summary.is_empty() {
        return Err(UI_STATUS_INVALID);
    }
    let digest_short = r.read_str(MAX_PROMPT_DIGEST_BYTES)?;
    let allow_label = r.read_str(MAX_PROMPT_LABEL_BYTES)?;
    let deny_label = r.read_str(MAX_PROMPT_LABEL_BYTES)?;
    let agent_reason = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_str(MAX_PROMPT_REASON_BYTES)?),
        _ => return Err(UI_STATUS_INVALID),
    };
    let detail_count = usize::from(r.read_u8()?);
    if detail_count > TRUSTED_PROMPT_MAX_DETAIL_LINES {
        return Err(UI_STATUS_BOUNDS);
    }
    let mut detail_lines: Vec<String> = Vec::with_capacity(detail_count);
    for _ in 0..detail_count {
        detail_lines.push(r.read_str(MAX_PROMPT_DETAIL_BYTES)?);
    }
    r.finish()?;
    Ok(TrustedPromptRequest {
        prompt_id,
        kind,
        title,
        actor,
        action_summary,
        detail_lines,
        agent_reason,
        digest_short,
        allow_label,
        deny_label,
        created_ms,
    })
}

fn read_u64(r: &mut Reader<'_>) -> Result<u64, u64> {
    let raw = r.read_exact(8)?;
    Ok(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}
