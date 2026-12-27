// SPDX-License-Identifier: Apache-2.0
//! Compositor-owned Trusted System Prompt routing for high-impact Agents app actions
//! (`Approve Once`, `For Mission`, and `Approve & Merge`, `P1 #8`).
//!
//! Security invariants:
//! - Never executes `approval.approve` or `mission.merge` directly from a normal app click.
//! - Displays a compositor-owned modal (`ui.trusted_prompt_show`) with the 800 ms
//!   anti-clickjacking arming delay and hardware-only input verification.
//! - Polls `ui.trusted_prompt_poll` non-blockingly on every UI tick and fails closed on
//!   `"deny"`, `"denied"`, `"dismissed"`, unexpected prompt disappearance, or IPC errors.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    TrustedPromptSpec, trusted_prompt_dismiss_request, trusted_prompt_poll_request,
    trusted_prompt_show_request,
};

use super::GuardBus;
use super::diff::ActiveDiffView;
use super::model::{ApprovalItem, MissionItem};
use super::state::GuardState;

/// Status bar text displayed while awaiting hardware confirmation on the Trusted System Prompt.
pub(super) const STATUS_AWAITING_TRUSTED_PROMPT: &str =
    "Awaiting Trusted System Prompt confirmation...";

// Wire caps matching `apps/rbus-broker/src/ui_client/trusted.rs`.
const MAX_PROMPT_TITLE_BYTES: usize = 128;
const MAX_PROMPT_ACTOR_BYTES: usize = 128;
const MAX_PROMPT_SUMMARY_BYTES: usize = 256;
const MAX_PROMPT_DIGEST_BYTES: usize = 64;
const MAX_PROMPT_LABEL_BYTES: usize = 48;
const MAX_PROMPT_REASON_BYTES: usize = 256;
const MAX_PROMPT_DETAIL_BYTES: usize = 160;
const MAX_PROMPT_DETAILS: usize = 8;

/// High-impact action deferred until the compositor Trusted System Prompt returns hardware allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PendingTrustedKind {
    ApproveOnce {
        ticket_id: u64,
        short_code: String,
    },
    ApproveForMission {
        ticket_id: u64,
        mission_id: u64,
        short_code: String,
    },
    MergeMission {
        mission_id: u64,
        title: String,
        expected_review_digest: String,
    },
}

/// Active compositor Trusted System Prompt awaiting human hardware confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PendingTrustedPrompt {
    pub(super) prompt_id: u64,
    pub(super) kind: PendingTrustedKind,
}

fn clip_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return String::from(raw);
    }
    if max_bytes <= 3 {
        let mut end = 0usize;
        for (idx, ch) in raw.char_indices() {
            if idx + ch.len_utf8() > max_bytes {
                break;
            }
            end = idx + ch.len_utf8();
        }
        return String::from(&raw[..end]);
    }
    let limit = max_bytes - 3;
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        if idx + ch.len_utf8() > limit {
            break;
        }
        end = idx + ch.len_utf8();
    }
    let mut out = String::from(&raw[..end]);
    out.push_str("...");
    out
}

fn sanitize_single_line(raw: &str, max_bytes: usize) -> String {
    let mut clean = String::new();
    let mut last_space = false;
    let scan_cap = max_bytes.saturating_add(4);
    for ch in raw.chars() {
        if clean.len() > scan_cap {
            break;
        }
        if ch == '\n' || ch == '\r' || ch == '\t' {
            if !last_space && !clean.is_empty() {
                clean.push(' ');
                last_space = true;
            }
        } else if !ch.is_control() {
            clean.push(ch);
            last_space = ch == ' ';
        }
    }
    clip_utf8_bytes(clean.trim(), max_bytes)
}

impl GuardState {
    pub(super) fn has_pending_trusted_prompt(&self) -> bool {
        self.pending_trusted.is_some()
    }

    fn actor_label_for(&self, session_id: Option<u64>, pid: u64) -> String {
        if let Some(sid) = session_id
            && let Some(sess) = self.sessions.iter().find(|s| s.id == sid)
        {
            return clip_utf8_bytes(
                &format!("{} (session #{sid}, pid:{pid})", sess.name),
                MAX_PROMPT_ACTOR_BYTES,
            );
        }
        if pid > 0
            && let Some(sess) = self.sessions.iter().find(|s| s.subject_pid == pid)
        {
            return clip_utf8_bytes(
                &format!("{} (pid:{pid})", sess.name),
                MAX_PROMPT_ACTOR_BYTES,
            );
        }
        if let Some(sid) = session_id {
            return clip_utf8_bytes(
                &format!("session #{sid} (pid:{pid})"),
                MAX_PROMPT_ACTOR_BYTES,
            );
        }
        clip_utf8_bytes(&format!("pid:{pid}"), MAX_PROMPT_ACTOR_BYTES)
    }

    pub(super) fn build_approval_trusted_spec(
        &self,
        ticket: &ApprovalItem,
        mission_id: Option<u64>,
    ) -> TrustedPromptSpec {
        let (title, allow_label, summary_suffix) = match mission_id {
            Some(mid) => (
                format!("Approve Action For Mission #{mid}"),
                String::from("Allow For Mission"),
                format!(" (mission #{mid})"),
            ),
            None => (
                String::from("Approve Agent Action (Once)"),
                String::from("Approve Once"),
                String::new(),
            ),
        };
        let action_summary = clip_utf8_bytes(
            &format!(
                "{}.{} on {}{summary_suffix}",
                ticket.service, ticket.action, ticket.resource
            ),
            MAX_PROMPT_SUMMARY_BYTES,
        );
        let mut detail_lines = Vec::new();
        let code_display = if !ticket.short_code.is_empty() {
            ticket.short_code.as_str()
        } else {
            ticket.short_digest()
        };
        detail_lines.push(clip_utf8_bytes(
            &format!("Ticket #{} | Code: {code_display}", ticket.id),
            MAX_PROMPT_DETAIL_BYTES,
        ));
        detail_lines.push(clip_utf8_bytes(
            &format!("Target: {}", ticket.resource),
            MAX_PROMPT_DETAIL_BYTES,
        ));
        if let Some(mid) = mission_id {
            let scope = self
                .missions
                .iter()
                .find(|m| m.id == mid)
                .map_or("/work", |m| m.scope.as_str());
            detail_lines.push(clip_utf8_bytes(
                &format!("Mission scope: #{mid} ({scope})"),
                MAX_PROMPT_DETAIL_BYTES,
            ));
        }
        let content = ticket.inspectable_content();
        if !content.is_empty() {
            detail_lines.push(clip_utf8_bytes(
                &format!("Content: {}", sanitize_single_line(content, 140)),
                MAX_PROMPT_DETAIL_BYTES,
            ));
        }
        if !ticket.precondition_summary.is_empty() {
            detail_lines.push(clip_utf8_bytes(
                &format!("Precondition: {}", ticket.precondition_summary),
                MAX_PROMPT_DETAIL_BYTES,
            ));
        } else if !ticket.request_digest.is_empty() {
            detail_lines.push(clip_utf8_bytes(
                &format!("Digest: sha256:{}", ticket.short_digest()),
                MAX_PROMPT_DETAIL_BYTES,
            ));
        }
        detail_lines.truncate(MAX_PROMPT_DETAILS);

        let agent_reason = ticket
            .agent_reason
            .as_deref()
            .map(|r| sanitize_single_line(r, MAX_PROMPT_REASON_BYTES))
            .filter(|s| !s.is_empty());

        TrustedPromptSpec {
            prompt_id: 0,
            kind: String::from("approval"),
            title: clip_utf8_bytes(&title, MAX_PROMPT_TITLE_BYTES),
            actor: self.actor_label_for(ticket.session_id, ticket.pid),
            action_summary,
            detail_lines,
            agent_reason,
            digest_short: clip_utf8_bytes(code_display, MAX_PROMPT_DIGEST_BYTES),
            allow_label: clip_utf8_bytes(&allow_label, MAX_PROMPT_LABEL_BYTES),
            deny_label: String::from("Deny"),
            created_ms: 0,
        }
    }

    pub(super) fn build_merge_trusted_spec(
        &self,
        mission: &MissionItem,
        diff: &ActiveDiffView,
    ) -> TrustedPromptSpec {
        let file_count = diff.files.len().max(mission.changes as usize);
        let title = clip_utf8_bytes(
            &format!("Approve & Merge Mission #{}", mission.id),
            MAX_PROMPT_TITLE_BYTES,
        );
        let action_summary = clip_utf8_bytes(
            &format!(
                "Merge {} ({file_count} file(s)) into live {}",
                mission.title, mission.scope
            ),
            MAX_PROMPT_SUMMARY_BYTES,
        );

        let mut detail_lines = Vec::new();
        detail_lines.push(clip_utf8_bytes(
            &format!(
                "Mission #{} | Branch: {} | Scope: {}",
                mission.id, mission.display_branch, mission.scope
            ),
            MAX_PROMPT_DETAIL_BYTES,
        ));
        detail_lines.push(clip_utf8_bytes(
            &format!("Review digest: {}", diff.review_digest),
            MAX_PROMPT_DETAIL_BYTES,
        ));
        for file in diff.files.iter().take(4) {
            detail_lines.push(clip_utf8_bytes(
                &format!(
                    "File: {} [{}] +{} -{}",
                    file.path, file.kind, file.added_lines, file.removed_lines
                ),
                MAX_PROMPT_DETAIL_BYTES,
            ));
        }
        detail_lines.truncate(MAX_PROMPT_DETAILS);

        let digest_short = if diff.review_digest.len() > 12 {
            &diff.review_digest[..12]
        } else {
            diff.review_digest.as_str()
        };
        let agent_reason = if mission.comment.trim().is_empty() {
            None
        } else {
            Some(sanitize_single_line(
                &mission.comment,
                MAX_PROMPT_REASON_BYTES,
            ))
        };

        TrustedPromptSpec {
            prompt_id: 0,
            kind: String::from("approval"),
            title,
            actor: self.actor_label_for(mission.session_id, mission.subject_pid),
            action_summary,
            detail_lines,
            agent_reason,
            digest_short: clip_utf8_bytes(digest_short, MAX_PROMPT_DIGEST_BYTES),
            allow_label: String::from("Approve & Merge"),
            deny_label: String::from("Cancel"),
            created_ms: 0,
        }
    }

    /// Initiates a compositor-owned Trusted System Prompt. Strictly fails closed if the
    /// compositor is unavailable or rejects the prompt request (never bypasses the prompt).
    pub(super) fn begin_trusted_prompt(
        &mut self,
        spec: TrustedPromptSpec,
        kind: PendingTrustedKind,
        bus: &mut impl GuardBus,
    ) {
        if self.pending_trusted.is_some() {
            self.status_line = String::from(STATUS_AWAITING_TRUSTED_PROMPT);
            return;
        }
        let req = trusted_prompt_show_request(&spec);
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let prompt_id = resp
                    .payload
                    .get("prompt_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if prompt_id == 0 {
                    self.status_line =
                        String::from("Blocked: Trusted System Prompt returned invalid prompt_id");
                    return;
                }
                self.pending_trusted = Some(PendingTrustedPrompt { prompt_id, kind });
                self.status_line = String::from(STATUS_AWAITING_TRUSTED_PROMPT);
            }
            Ok(resp) => {
                let err = resp
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .or_else(|| resp.status.err().map(|e| e.as_str()))
                    .unwrap_or("trusted_prompt_failed");
                self.status_line = format!("Blocked: Trusted System Prompt unavailable ({err})");
            }
            Err(err) => {
                self.status_line = format!(
                    "Blocked: Trusted System Prompt unavailable ({})",
                    err.as_str()
                );
            }
        }
    }

    /// Polls `ui.trusted_prompt_poll` non-blockingly when a Trusted System Prompt is active.
    ///
    /// Returns `true` when the prompt resolved (executed or aborted) so the caller re-renders.
    pub(super) fn poll_trusted_prompt(&mut self, bus: &mut impl GuardBus) -> bool {
        let Some(pending) = self.pending_trusted.clone() else {
            return false;
        };
        let req = trusted_prompt_poll_request();
        let resp = match bus.call(&req) {
            Ok(r) if r.status.is_ok() => r,
            Ok(r) => {
                let detail = r
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .or_else(|| r.status.err().map(|e| e.as_str()))
                    .unwrap_or("poll_failed");
                self.pending_trusted = None;
                self.status_line = format!("Aborted: Trusted System Prompt error ({detail})");
                return true;
            }
            Err(err) => {
                self.pending_trusted = None;
                self.status_line =
                    format!("Aborted: Trusted System Prompt error ({})", err.as_str());
                return true;
            }
        };

        let active = resp
            .payload
            .get("active")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let decision = resp
            .payload
            .get("decision")
            .and_then(Value::as_str)
            .unwrap_or("none");
        let has_decision = resp
            .payload
            .get("has_decision")
            .and_then(Value::as_bool)
            .unwrap_or(!decision.is_empty() && !decision.eq_ignore_ascii_case("none"));
        let decision_prompt_id = resp
            .payload
            .get("decision_prompt_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let decision_matches =
            has_decision && (decision_prompt_id == 0 || decision_prompt_id == pending.prompt_id);
        if decision_matches {
            self.pending_trusted = None;
            if decision.eq_ignore_ascii_case("allow") || decision.eq_ignore_ascii_case("approved") {
                match pending.kind {
                    PendingTrustedKind::ApproveOnce {
                        ticket_id,
                        short_code,
                    } => {
                        self.execute_approved_once(ticket_id, &short_code, bus);
                    }
                    PendingTrustedKind::ApproveForMission {
                        ticket_id,
                        mission_id,
                        short_code,
                    } => {
                        self.execute_approved_for_mission(ticket_id, mission_id, &short_code, bus);
                    }
                    PendingTrustedKind::MergeMission {
                        mission_id,
                        title,
                        expected_review_digest,
                    } => {
                        self.execute_merge_mission(
                            mission_id,
                            &title,
                            &expected_review_digest,
                            bus,
                        );
                    }
                }
            } else if decision.eq_ignore_ascii_case("deny")
                || decision.eq_ignore_ascii_case("denied")
            {
                self.status_line = String::from("Aborted: Trusted System Prompt denied");
            } else {
                self.status_line = String::from("Aborted: Trusted System Prompt dismissed");
            }
            return true;
        }

        if !active {
            self.pending_trusted = None;
            self.status_line = String::from("Aborted: Trusted System Prompt dismissed");
            return true;
        }

        false
    }

    /// Dismisses any active compositor Trusted System Prompt before window teardown.
    pub(super) fn dismiss_pending_trusted_prompt(&mut self, bus: &mut impl GuardBus) {
        if let Some(pending) = self.pending_trusted.take() {
            let _ = bus.call(&trusted_prompt_dismiss_request(Some(pending.prompt_id)));
        }
    }
}
