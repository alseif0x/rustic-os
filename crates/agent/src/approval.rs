// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` exact-content approval state machine, confirmation short codes,
//! request-time preconditions (`Stat.generation` / mission `review_digest`), and
//! decision records (`once`, `for_mission`, `deny`, `request_changes`).

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use rustic_rbus::SubjectId;

use crate::session::AgentSessionId;

/// Length of the deterministic hexadecimal confirmation code shown to human reviewers.
pub const SHORT_CODE_LEN: usize = 6;
/// Maximum byte length of a stored approval preview summary (`approval.show`).
pub const MAX_APPROVAL_PREVIEW_LEN: usize = 8_192;
/// Maximum byte length of a concise preview summary in `approval.list`.
pub const MAX_APPROVAL_LIST_PREVIEW_LEN: usize = 256;
/// Default byte slice length returned by `approval.show` for `full_content` / `content_preview`.
pub const DEFAULT_APPROVAL_SHOW_MAX_BYTES: usize = 8_192;
/// Hard ceiling on `max_bytes` returned by a single `approval.show` call (matches wire ticket cap).
pub const MAX_APPROVAL_SHOW_MAX_BYTES: usize = 32_768;
/// Maximum byte length of a caller-supplied untrusted `agent_reason`.
pub const MAX_AGENT_REASON_LEN: usize = 256;
/// Maximum byte length of a human reviewer's `decision_comment`.
pub const MAX_DECISION_COMMENT_LEN: usize = 256;
/// Recommended client poll interval in milliseconds for `approval.wait` / `mission.wait`.
pub const APPROVAL_WAIT_RECOMMENDED_POLL_MS: u64 = 250;
/// Maximum recommended client wait window in seconds (fits within 45s Codex/Claude timeout).
pub const APPROVAL_WAIT_MAX_WAIT_S: u64 = 45;

/// Errors returned by exact-content approval state transitions and validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    NotPending,
    AlreadyFinal,
    Expired,
    ShortCodeMismatch,
    InvalidMissionId,
    InvalidDecisionMode,
    NotApproved,
    AlreadyExecuted,
    PreconditionFailed,
}

impl ApprovalError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotPending => "approval_not_pending",
            Self::AlreadyFinal => "approval_already_final",
            Self::Expired => "approval_expired",
            Self::ShortCodeMismatch => "short_code_mismatch",
            Self::InvalidMissionId => "invalid_mission_id",
            Self::InvalidDecisionMode => "invalid_decision_mode",
            Self::NotApproved => "approval_not_approved",
            Self::AlreadyExecuted => "approval_already_executed",
            Self::PreconditionFailed => "precondition_failed",
        }
    }
}

/// Human reviewer decision recorded on an exact-content approval request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalDecisionKind {
    /// Execute this exact canonical request at most once.
    Once,
    /// Allow matching calls under the same live grants while `mission_id` stays active.
    ForMission { mission_id: u64 },
    /// Permanently reject the request (with optional human comment).
    Deny,
    /// Reject merge/review and return a submitted mission back to `Open` with human feedback.
    RequestChanges,
}

impl ApprovalDecisionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::ForMission { .. } => "for_mission",
            Self::Deny => "deny",
            Self::RequestChanges => "request_changes",
        }
    }

    pub const fn mission_id(self) -> Option<u64> {
        match self {
            Self::ForMission { mission_id } => Some(mission_id),
            Self::Once | Self::Deny | Self::RequestChanges => None,
        }
    }

    /// Parses a wire/CLI decision mode string into an [`ApprovalDecisionKind`].
    pub fn parse(raw: &str, mission_id: Option<u64>) -> Result<Self, ApprovalError> {
        match raw.trim() {
            "once" => Ok(Self::Once),
            "for_mission" => match mission_id {
                Some(mid) if mid > 0 => Ok(Self::ForMission { mission_id: mid }),
                _ => Err(ApprovalError::InvalidMissionId),
            },
            "deny" => Ok(Self::Deny),
            "request_changes" => Ok(Self::RequestChanges),
            _ => Err(ApprovalError::InvalidDecisionMode),
        }
    }
}

/// Request-time state precondition that must still hold before approval execution proceeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalPrecondition {
    /// Target file `Stat.generation` captured when the call was queued (`0` = did not exist).
    FileGeneration {
        path: String,
        expected_generation: u64,
    },
    /// Source and destination `Stat.generation` captured for a rename (`0` = did not exist).
    FileRename {
        source_path: String,
        source_generation: u64,
        dest_path: String,
        dest_generation: u64,
    },
    /// Submitted (or active) mission review digest and frozen branch generation.
    MissionReviewDigest {
        mission_id: u64,
        review_digest: String,
        frozen_generation: Option<u64>,
    },
}

impl ApprovalPrecondition {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::FileGeneration { .. } => "file_generation",
            Self::FileRename { .. } => "file_rename",
            Self::MissionReviewDigest { .. } => "mission_review_digest",
        }
    }

    pub fn path(&self) -> Option<&str> {
        match self {
            Self::FileGeneration { path, .. } => Some(path.as_str()),
            Self::FileRename { source_path, .. } => Some(source_path.as_str()),
            Self::MissionReviewDigest { .. } => None,
        }
    }

    pub const fn expected_generation(&self) -> Option<u64> {
        match self {
            Self::FileGeneration {
                expected_generation,
                ..
            } => Some(*expected_generation),
            Self::FileRename {
                source_generation, ..
            } => Some(*source_generation),
            Self::MissionReviewDigest {
                frozen_generation, ..
            } => *frozen_generation,
        }
    }

    pub const fn mission_id(&self) -> Option<u64> {
        match self {
            Self::MissionReviewDigest { mission_id, .. } => Some(*mission_id),
            Self::FileGeneration { .. } | Self::FileRename { .. } => None,
        }
    }

    pub fn review_digest(&self) -> Option<&str> {
        match self {
            Self::MissionReviewDigest { review_digest, .. } => Some(review_digest.as_str()),
            Self::FileGeneration { .. } | Self::FileRename { .. } => None,
        }
    }

    /// Formats a concise human-readable description for console/UI inspection.
    pub fn describe(&self) -> String {
        match self {
            Self::FileGeneration {
                path,
                expected_generation,
            } => format!("file {path} gen={expected_generation}"),
            Self::FileRename {
                source_path,
                source_generation,
                dest_path,
                dest_generation,
            } => format!(
                "rename {source_path} (gen={source_generation}) -> {dest_path} (gen={dest_generation})"
            ),
            Self::MissionReviewDigest {
                mission_id,
                review_digest,
                frozen_generation,
            } => {
                let prefix_len = review_digest.len().min(12);
                let prefix = &review_digest[..prefix_len];
                match frozen_generation {
                    Some(g) => format!("mission {mission_id} digest={prefix} gen={g}"),
                    None => format!("mission {mission_id} digest={prefix}"),
                }
            }
        }
    }
}

/// Lifecycle state of an [`ExactApprovalRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalStatus {
    /// Awaiting human review.
    Pending,
    /// Approved for a single exact execution (awaiting caller retry or `approval.execute`).
    ApprovedOnce,
    /// Approved while `mission_id` stays active and live grants remain valid.
    ApprovedForMission { mission_id: u64 },
    /// Exact stored call executed once and permanently consumed.
    Executed,
    /// Rejected by human reviewer (`Deny` or `RequestChanges`).
    Denied,
    /// Expired before decision or execution.
    Expired,
    /// Live `Stat.generation` or mission `review_digest` no longer matched request-time state.
    PreconditionFailed,
    /// Closed because the requesting subject disconnected or its grant/session/mission ended.
    Closed,
}

impl ApprovalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ApprovedOnce => "approved_once",
            Self::ApprovedForMission { .. } => "approved_for_mission",
            Self::Executed => "executed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::PreconditionFailed => "precondition_failed",
            Self::Closed => "closed",
        }
    }

    /// Backward-compatible legacy `state` string expected by existing scripts and Agent Guard UI.
    pub const fn legacy_state_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ApprovedOnce | Self::ApprovedForMission { .. } => "approved",
            Self::Executed => "executed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::PreconditionFailed => "precondition_failed",
            Self::Closed => "closed",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Pending | Self::ApprovedOnce | Self::ApprovedForMission { .. }
        )
    }

    pub const fn is_resolved(self) -> bool {
        !matches!(self, Self::Pending)
    }

    pub const fn mission_id(self) -> Option<u64> {
        match self {
            Self::ApprovedForMission { mission_id } => Some(mission_id),
            _ => None,
        }
    }
}

/// Parameters required to construct a new `Pending` [`ExactApprovalRecord`].
pub struct NewExactApprovalParams {
    pub id: u64,
    pub session_id: Option<AgentSessionId>,
    pub subject: SubjectId,
    pub service: String,
    pub action: String,
    pub resource: String,
    pub request_digest: [u8; 32],
    pub preview: String,
    pub agent_reason: Option<String>,
    pub precondition: Option<ApprovalPrecondition>,
    pub created_tick: u64,
    pub expires_tick: u64,
}

/// Exact-content human approval record bound to a canonical SHA-256 request digest,
/// deterministic 6-char confirmation `short_code`, separated untrusted `agent_reason`,
/// and request-time `precondition`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactApprovalRecord {
    pub id: u64,
    pub session_id: Option<AgentSessionId>,
    pub subject: SubjectId,
    pub service: String,
    pub action: String,
    pub resource: String,
    pub request_digest_hex: String,
    pub short_code: String,
    pub preview: String,
    /// Caller-supplied explanation — strictly untrusted and separated from broker preview.
    pub agent_reason: Option<String>,
    pub precondition: Option<ApprovalPrecondition>,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub status: ApprovalStatus,
    pub decision_kind: Option<ApprovalDecisionKind>,
    pub decision_comment: Option<String>,
    pub executed_audit_seq: Option<u64>,
    pub decided_tick: Option<u64>,
}

impl ExactApprovalRecord {
    /// Creates a new `Pending` approval record with deterministic digest hex and 6-char short code.
    pub fn new(params: NewExactApprovalParams) -> Self {
        let request_digest_hex = hex_encode_digest(&params.request_digest);
        let short_code = compute_short_code(params.id, &params.request_digest);
        let preview = sanitize_approval_text(&params.preview, MAX_APPROVAL_PREVIEW_LEN);
        let agent_reason = params
            .agent_reason
            .as_deref()
            .and_then(|raw| sanitize_optional_text(raw, MAX_AGENT_REASON_LEN));
        Self {
            id: params.id,
            session_id: params.session_id.filter(|&sid| sid > 0),
            subject: params.subject,
            service: params.service,
            action: params.action,
            resource: params.resource,
            request_digest_hex,
            short_code,
            preview,
            agent_reason,
            precondition: params.precondition,
            created_tick: params.created_tick,
            expires_tick: params.expires_tick,
            status: ApprovalStatus::Pending,
            decision_kind: None,
            decision_comment: None,
            executed_audit_seq: None,
            decided_tick: None,
        }
    }

    /// Returns the effective status at monotonic `tick` (surfacing expiry without mutating).
    pub const fn effective_status(&self, tick: u64) -> ApprovalStatus {
        if self.status.is_active() && tick >= self.expires_tick {
            ApprovalStatus::Expired
        } else {
            self.status
        }
    }

    /// Returns `true` while this ticket may still be decided or used at `tick`.
    pub const fn is_live(&self, tick: u64) -> bool {
        self.status.is_active() && tick < self.expires_tick
    }

    /// Returns `true` if a human decision, execution, expiry, or failure has resolved the ticket.
    pub const fn is_resolved(&self, tick: u64) -> bool {
        self.effective_status(tick).is_resolved()
    }

    /// Verifies a reviewer-entered confirmation code against this ticket's deterministic `short_code`.
    pub fn verify_short_code(&self, candidate: &str) -> Result<(), ApprovalError> {
        let trimmed = candidate.trim();
        if trimmed.len() == SHORT_CODE_LEN && trimmed.eq_ignore_ascii_case(&self.short_code) {
            Ok(())
        } else {
            Err(ApprovalError::ShortCodeMismatch)
        }
    }

    /// Approves a `Pending` ticket for single-shot exact execution.
    pub fn approve_once(&mut self, tick: u64, comment: Option<&str>) -> Result<(), ApprovalError> {
        if self.status == ApprovalStatus::Executed {
            return Err(ApprovalError::AlreadyExecuted);
        }
        if self.status != ApprovalStatus::Pending {
            return Err(ApprovalError::NotPending);
        }
        if tick >= self.expires_tick {
            self.status = ApprovalStatus::Expired;
            return Err(ApprovalError::Expired);
        }
        self.status = ApprovalStatus::ApprovedOnce;
        self.decision_kind = Some(ApprovalDecisionKind::Once);
        self.decision_comment =
            comment.and_then(|c| sanitize_optional_text(c, MAX_DECISION_COMMENT_LEN));
        self.decided_tick = Some(tick);
        Ok(())
    }

    /// Approves a `Pending` ticket for matching calls while `mission_id` stays active.
    pub fn approve_for_mission(
        &mut self,
        mission_id: u64,
        tick: u64,
        comment: Option<&str>,
    ) -> Result<(), ApprovalError> {
        if mission_id == 0 {
            return Err(ApprovalError::InvalidMissionId);
        }
        if self.status == ApprovalStatus::Executed {
            return Err(ApprovalError::AlreadyExecuted);
        }
        if self.status != ApprovalStatus::Pending {
            return Err(ApprovalError::NotPending);
        }
        if tick >= self.expires_tick {
            self.status = ApprovalStatus::Expired;
            return Err(ApprovalError::Expired);
        }
        self.status = ApprovalStatus::ApprovedForMission { mission_id };
        self.decision_kind = Some(ApprovalDecisionKind::ForMission { mission_id });
        self.decision_comment =
            comment.and_then(|c| sanitize_optional_text(c, MAX_DECISION_COMMENT_LEN));
        self.decided_tick = Some(tick);
        Ok(())
    }

    /// Permanently denies a `Pending` or active-approved ticket, recording an optional human comment.
    pub fn deny_with_comment(
        &mut self,
        tick: u64,
        comment: Option<&str>,
    ) -> Result<(), ApprovalError> {
        if !self.status.is_active() {
            return Err(ApprovalError::AlreadyFinal);
        }
        self.status = ApprovalStatus::Denied;
        self.decision_kind = Some(ApprovalDecisionKind::Deny);
        self.decision_comment =
            comment.and_then(|c| sanitize_optional_text(c, MAX_DECISION_COMMENT_LEN));
        self.decided_tick = Some(tick);
        Ok(())
    }

    /// Records a `RequestChanges` review decision on an active ticket with optional human feedback.
    pub fn request_changes_with_comment(
        &mut self,
        tick: u64,
        comment: Option<&str>,
    ) -> Result<(), ApprovalError> {
        if !self.status.is_active() {
            return Err(ApprovalError::AlreadyFinal);
        }
        self.status = ApprovalStatus::Denied;
        self.decision_kind = Some(ApprovalDecisionKind::RequestChanges);
        self.decision_comment =
            comment.and_then(|c| sanitize_optional_text(c, MAX_DECISION_COMMENT_LEN));
        self.decided_tick = Some(tick);
        Ok(())
    }

    /// Marks an approved single-shot ticket as permanently `Executed` with its audit sequence.
    ///
    /// For `ApprovedForMission`, records `executed_audit_seq` once while keeping the standing
    /// mission approval active until the mission ends (preventing double direct execution).
    pub fn mark_executed(&mut self, audit_seq: u64, tick: u64) -> Result<(), ApprovalError> {
        if self.status == ApprovalStatus::Executed {
            return Err(ApprovalError::AlreadyExecuted);
        }
        if tick >= self.expires_tick && self.status.is_active() {
            self.status = ApprovalStatus::Expired;
            return Err(ApprovalError::Expired);
        }
        match self.status {
            ApprovalStatus::ApprovedOnce => {
                self.status = ApprovalStatus::Executed;
                self.executed_audit_seq = Some(audit_seq);
                Ok(())
            }
            ApprovalStatus::ApprovedForMission { .. } => {
                if self.executed_audit_seq.is_some() {
                    return Err(ApprovalError::AlreadyExecuted);
                }
                self.executed_audit_seq = Some(audit_seq);
                Ok(())
            }
            ApprovalStatus::Pending
            | ApprovalStatus::Denied
            | ApprovalStatus::Expired
            | ApprovalStatus::PreconditionFailed
            | ApprovalStatus::Closed => Err(ApprovalError::NotApproved),
            ApprovalStatus::Executed => Err(ApprovalError::AlreadyExecuted),
        }
    }

    /// Marks the ticket as `PreconditionFailed` because live state diverged from request time.
    pub fn mark_precondition_failed(&mut self, tick: u64, detail: Option<&str>) {
        if self.status.is_active() {
            self.status = ApprovalStatus::PreconditionFailed;
            if self.decided_tick.is_none() {
                self.decided_tick = Some(tick);
            }
            if self.decision_comment.is_none() {
                self.decision_comment =
                    detail.and_then(|d| sanitize_optional_text(d, MAX_DECISION_COMMENT_LEN));
            }
        }
    }

    /// Transitions an active ticket to `Expired` when `tick >= expires_tick`.
    pub fn expire(&mut self, tick: u64) -> bool {
        if self.status.is_active() && tick >= self.expires_tick {
            self.status = ApprovalStatus::Expired;
            true
        } else {
            false
        }
    }

    /// Closes an unfinished ticket when its owning subject, grant, session, or mission ends.
    pub fn close(&mut self) -> bool {
        if self.status.is_active() {
            self.status = ApprovalStatus::Closed;
            true
        } else {
            false
        }
    }

    /// Returns the first `n` hexadecimal characters of `request_digest_hex`.
    pub fn digest_prefix(&self, n: usize) -> &str {
        let len = n.min(self.request_digest_hex.len());
        &self.request_digest_hex[..len]
    }
}

/// Encodes a 32-byte SHA-256 digest as 64 lowercase hexadecimal ASCII characters.
pub fn hex_encode_digest(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Derives a deterministic 6-character lowercase hexadecimal confirmation code from
/// `id` and `request_digest` for human console/UI confirmation.
pub fn compute_short_code(id: u64, request_digest: &[u8; 32]) -> String {
    let mut input = [0u8; 18 + 8 + 32];
    input[..18].copy_from_slice(b"rustic-approval-v1");
    input[18..26].copy_from_slice(&id.to_le_bytes());
    input[26..58].copy_from_slice(request_digest);
    let hash = rustic_crypto::sha256(&input);
    format!("{:02x}{:02x}{:02x}", hash[0], hash[1], hash[2])
}

/// Strips ASCII control characters / newlines and bounds `raw` to `max_len` UTF-8 bytes so
/// untrusted strings cannot forge terminal lines or escape sequences.
pub fn sanitize_approval_text(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    let mut last_was_space = false;
    for ch in raw.trim().chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if mapped == ' ' {
            if last_was_space {
                continue;
            }
            last_was_space = true;
        } else {
            last_was_space = false;
        }
        if out.len() + mapped.len_utf8() > max_len {
            break;
        }
        out.push(mapped);
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn sanitize_optional_text(raw: &str, max_len: usize) -> Option<String> {
    let cleaned = sanitize_approval_text(raw, max_len);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(seed: u8) -> [u8; 32] {
        rustic_crypto::sha256(&[seed; 16])
    }

    fn sample_record(id: u64, seed: u8) -> ExactApprovalRecord {
        ExactApprovalRecord::new(NewExactApprovalParams {
            id,
            session_id: Some(9),
            subject: SubjectId::new(1, 7),
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from("/work/alpha/doc.txt"),
            request_digest: sample_digest(seed),
            preview: String::from("write /work/alpha/doc.txt [overwrite gen=1]"),
            agent_reason: Some(String::from("fix typo\nin doc\x1b[31m")),
            precondition: Some(ApprovalPrecondition::FileGeneration {
                path: String::from("/work/alpha/doc.txt"),
                expected_generation: 1,
            }),
            created_tick: 100,
            expires_tick: 1_000,
        })
    }

    #[test]
    fn short_code_is_deterministic_bound_to_id_and_digest_and_verifies_case_insensitively() {
        let r1 = sample_record(1, 0xAA);
        let r1_same = sample_record(1, 0xAA);
        let r2_diff_id = sample_record(2, 0xAA);
        let r1_diff_digest = sample_record(1, 0xBB);

        assert_eq!(r1.short_code.len(), SHORT_CODE_LEN);
        assert_eq!(r1.request_digest_hex.len(), 64);
        assert_eq!(r1.short_code, r1_same.short_code);
        assert_ne!(r1.short_code, r2_diff_id.short_code);
        assert_ne!(r1.short_code, r1_diff_digest.short_code);

        assert_eq!(r1.verify_short_code(&r1.short_code), Ok(()));
        assert_eq!(
            r1.verify_short_code(&format!("  {}  ", r1.short_code.to_ascii_uppercase())),
            Ok(())
        );
        assert_eq!(
            r1.verify_short_code("000000"),
            Err(ApprovalError::ShortCodeMismatch)
        );
        assert_eq!(
            r1.verify_short_code(&r1.short_code[..4]),
            Err(ApprovalError::ShortCodeMismatch)
        );
    }

    #[test]
    fn untrusted_agent_reason_is_sanitized_against_control_and_newline_injection() {
        let r = sample_record(1, 1);
        assert_eq!(r.agent_reason.as_deref(), Some("fix typo in doc [31m"));
        assert!(!r.agent_reason.as_deref().unwrap().contains('\n'));
        assert!(!r.agent_reason.as_deref().unwrap().contains('\x1b'));
    }

    #[test]
    fn approve_once_and_mark_executed_are_strictly_single_shot() {
        let mut r = sample_record(1, 2);
        assert_eq!(r.status, ApprovalStatus::Pending);
        assert!(!r.is_resolved(150));

        // Cannot execute before approval.
        assert_eq!(r.mark_executed(55, 150), Err(ApprovalError::NotApproved));

        // Approve once succeeds; approving a second time fails.
        assert_eq!(r.approve_once(150, Some("looks good")), Ok(()));
        assert_eq!(r.status, ApprovalStatus::ApprovedOnce);
        assert_eq!(r.status.legacy_state_str(), "approved");
        assert_eq!(r.decision_kind, Some(ApprovalDecisionKind::Once));
        assert_eq!(r.decision_comment.as_deref(), Some("looks good"));
        assert_eq!(r.approve_once(151, None), Err(ApprovalError::NotPending));

        // Execute once succeeds; executing again or re-approving or denying fails.
        assert_eq!(r.mark_executed(88, 160), Ok(()));
        assert_eq!(r.status, ApprovalStatus::Executed);
        assert_eq!(r.executed_audit_seq, Some(88));
        assert!(!r.is_live(160));
        assert_eq!(
            r.mark_executed(89, 161),
            Err(ApprovalError::AlreadyExecuted)
        );
        assert_eq!(
            r.approve_once(162, None),
            Err(ApprovalError::AlreadyExecuted)
        );
        assert_eq!(
            r.deny_with_comment(163, Some("late")),
            Err(ApprovalError::AlreadyFinal)
        );
    }

    #[test]
    fn approve_for_mission_requires_valid_mission_and_closes_cleanly() {
        let mut r = sample_record(3, 3);
        assert_eq!(
            r.approve_for_mission(0, 120, None),
            Err(ApprovalError::InvalidMissionId)
        );
        assert_eq!(
            r.approve_for_mission(42, 120, Some("scoped to mission 42")),
            Ok(())
        );
        assert_eq!(
            r.status,
            ApprovalStatus::ApprovedForMission { mission_id: 42 }
        );
        assert_eq!(r.status.legacy_state_str(), "approved");
        assert_eq!(r.status.mission_id(), Some(42));
        assert!(r.is_live(500));

        // Direct execution records audit_seq once and prevents double direct execution.
        assert_eq!(r.mark_executed(99, 121), Ok(()));
        assert_eq!(r.executed_audit_seq, Some(99));
        assert_eq!(
            r.mark_executed(100, 122),
            Err(ApprovalError::AlreadyExecuted)
        );
        assert_eq!(
            r.status,
            ApprovalStatus::ApprovedForMission { mission_id: 42 }
        );

        // Closing immediately terminates the mission approval.
        assert!(r.close());
        assert_eq!(r.status, ApprovalStatus::Closed);
        assert!(!r.is_live(125));
        assert!(!r.close());
    }

    #[test]
    fn expired_ticket_cannot_be_approved_or_executed() {
        let mut r = sample_record(4, 4);
        assert_eq!(r.effective_status(1_000), ApprovalStatus::Expired);
        assert!(r.is_resolved(1_000));
        assert_eq!(r.approve_once(1_000, None), Err(ApprovalError::Expired));
        assert_eq!(r.status, ApprovalStatus::Expired);

        let mut r2 = sample_record(5, 5);
        assert_eq!(r2.approve_once(200, None), Ok(()));
        assert_eq!(r2.mark_executed(12, 1_000), Err(ApprovalError::Expired));
        assert_eq!(r2.status, ApprovalStatus::Expired);

        let mut r3 = sample_record(6, 6);
        assert!(!r3.expire(999));
        assert!(r3.expire(1_000));
        assert_eq!(r3.status, ApprovalStatus::Expired);
    }

    #[test]
    fn deny_request_changes_and_precondition_failed_transitions() {
        let mut r1 = sample_record(7, 7);
        assert_eq!(r1.deny_with_comment(200, Some("do not touch doc")), Ok(()));
        assert_eq!(r1.status, ApprovalStatus::Denied);
        assert_eq!(r1.decision_kind, Some(ApprovalDecisionKind::Deny));
        assert_eq!(r1.decision_comment.as_deref(), Some("do not touch doc"));
        assert_eq!(r1.mark_executed(1, 201), Err(ApprovalError::NotApproved));

        let mut r2 = sample_record(8, 8);
        assert_eq!(
            r2.request_changes_with_comment(210, Some("split into smaller edit")),
            Ok(())
        );
        assert_eq!(r2.status, ApprovalStatus::Denied);
        assert_eq!(r2.decision_kind, Some(ApprovalDecisionKind::RequestChanges));
        assert_eq!(
            r2.decision_comment.as_deref(),
            Some("split into smaller edit")
        );

        let mut r3 = sample_record(9, 9);
        r3.mark_precondition_failed(220, Some("generation changed 1 -> 2"));
        assert_eq!(r3.status, ApprovalStatus::PreconditionFailed);
        assert_eq!(
            r3.decision_comment.as_deref(),
            Some("generation changed 1 -> 2")
        );
        assert_eq!(r3.approve_once(221, None), Err(ApprovalError::NotPending));
    }

    #[test]
    fn decision_kind_parse_and_precondition_describe() {
        assert_eq!(
            ApprovalDecisionKind::parse("once", None),
            Ok(ApprovalDecisionKind::Once)
        );
        assert_eq!(
            ApprovalDecisionKind::parse("for_mission", Some(5)),
            Ok(ApprovalDecisionKind::ForMission { mission_id: 5 })
        );
        assert_eq!(
            ApprovalDecisionKind::parse("for_mission", None),
            Err(ApprovalError::InvalidMissionId)
        );
        assert_eq!(
            ApprovalDecisionKind::parse("deny", None),
            Ok(ApprovalDecisionKind::Deny)
        );
        assert_eq!(
            ApprovalDecisionKind::parse("request_changes", None),
            Ok(ApprovalDecisionKind::RequestChanges)
        );
        assert_eq!(
            ApprovalDecisionKind::parse("bogus", None),
            Err(ApprovalError::InvalidDecisionMode)
        );

        let p_file = ApprovalPrecondition::FileGeneration {
            path: String::from("/work/a.txt"),
            expected_generation: 3,
        };
        assert_eq!(p_file.kind_str(), "file_generation");
        assert_eq!(p_file.path(), Some("/work/a.txt"));
        assert_eq!(p_file.expected_generation(), Some(3));
        assert!(p_file.describe().contains("gen=3"));

        let p_mission = ApprovalPrecondition::MissionReviewDigest {
            mission_id: 7,
            review_digest: String::from("0123456789abcdef0123456789abcdef"),
            frozen_generation: Some(11),
        };
        assert_eq!(p_mission.kind_str(), "mission_review_digest");
        assert_eq!(p_mission.mission_id(), Some(7));
        assert_eq!(p_mission.expected_generation(), Some(11));
        assert!(p_mission.describe().contains("mission 7"));
    }
}
