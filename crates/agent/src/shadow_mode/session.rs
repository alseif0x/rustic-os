// SPDX-License-Identifier: Apache-2.0
//! Isolated `ShadowRecorder`, longitudinal 7-day simulation runner, human review calibration,
//! full proposal purging, and narrow single-category live policy promotion with zero backlog
//! replay (`#310`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, ConfirmationPolicy};

use crate::continuum_privacy::is_hard_excluded_path;
use crate::intent::is_coarse_tier_token;
use crate::policy::{AgentPolicy, PolicyRule, PolicyScope, parse_policy, render_policy};
use crate::session::{AgentKind, MAX_AGENT_TTL, validate_agent_name};

use super::mailbox::SyntheticMailbox;
use super::{
    DataExposureReport, MAX_SHADOW_PROPOSALS, MAX_SHADOW_SKIPPED_TOOLS, ReviewDecision,
    SHADOW_MODE_SCHEMA, ShadowActionKind, ShadowError, ShadowReadScope, ShadowSkipReason,
    clean_shadow_text,
};

/// Descriptor declaring whether a tool has a verified safe read-only simulation mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowToolDescriptor {
    pub tool_id: String,
    pub action_kind: ShadowActionKind,
    pub supports_safe_read_only_simulation: bool,
    pub requires_remote_model: bool,
    pub limitation_note: String,
}

/// Explanation recorded whenever a tool lacks a verified safe read-only simulation mode
/// (or is otherwise skipped safely without invocation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedShadowTool {
    pub tool_id: String,
    pub action_kind: ShadowActionKind,
    pub reason: ShadowSkipReason,
    pub explanation: String,
    pub tick: u64,
}

/// One simulated action captured by [`ShadowRecorder`].
///
/// Always carries `simulated_only = true` and `permanently_inert = true` so historical
/// shadow proposals can NEVER be replayed when a category is later promoted to live work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowProposal {
    pub proposal_id: u64,
    pub day_index: u32,
    pub proposed_tick: u64,
    pub tool_id: String,
    pub action_kind: ShadowActionKind,
    pub target_message_id: Option<String>,
    pub summary: String,
    pub simulated_payload: String,
    pub predicted_harmful_if_wrong: bool,
    pub simulated_only: bool,
    pub permanently_inert: bool,
    pub review_decision: ReviewDecision,
    pub edited_payload: Option<String>,
    pub reviewer_note: Option<String>,
    pub marked_harmful_false_positive: bool,
    pub reviewed_tick: Option<u64>,
}

/// Human review input passed to [`ShadowSession::review_proposal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewInput {
    pub decision: ReviewDecision,
    pub edited_payload: Option<String>,
    pub harmful_false_positive: bool,
    pub note: Option<String>,
    pub reviewed_tick: u64,
}

/// Execution mode of one [`ShadowActionKind`] within a [`ShadowSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowExecutionMode {
    SimulatedOnly,
    LivePolicyScoped,
}

impl ShadowExecutionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SimulatedOnly => "simulated_only",
            Self::LivePolicyScoped => "live_policy_scoped",
        }
    }
}

/// Per-action-class accuracy & safety metrics derived strictly from human reviews.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowCategoryMetrics {
    pub action_kind: ShadowActionKind,
    pub total_proposals: usize,
    pub reviewed_count: usize,
    pub accepted_count: usize,
    pub rejected_count: usize,
    pub edited_count: usize,
    pub skipped_count: usize,
    pub unreviewed_count: usize,
    pub harmful_false_positives: usize,
    /// Acceptance rate over **reviewed** proposals only (`0..=10_000` bps); `None` when
    /// `reviewed_count == 0` so unreviewed proposals NEVER raise trust!
    pub reviewed_acceptance_rate_bps: Option<u32>,
    /// Structural invariant: unreviewed proposals NEVER infer trust or trigger promotion.
    pub unreviewed_never_infers_trust: bool,
    pub execution_mode: ShadowExecutionMode,
}

/// Aggregate longitudinal calibration report across all 6 [`ShadowActionKind`] classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowCalibrationReport {
    pub schema_version: String,
    pub session_id: String,
    pub total_proposals: usize,
    pub outbound_action_requests: u64,
    pub replayed_backlog_count: u64,
    pub unreviewed_never_infers_trust: bool,
    pub indefinite_simulation_allowed: bool,
    pub categories: Vec<ShadowCategoryMetrics>,
}

/// Concrete `ADR-0002` scoped live policy produced ONLY by explicit human promotion of ONE category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowLivePolicy {
    pub category: ShadowActionKind,
    pub reviewer: String,
    pub reason: String,
    pub promoted_tick: u64,
    pub rule: PolicyRule,
    pub rendered_policy_text: String,
}

/// Explicit human promotion request for ONE narrow [`ShadowActionKind`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionRequest {
    pub category: ShadowActionKind,
    pub reviewer: String,
    pub reason: String,
    pub agent_name: String,
    pub agent_kind: AgentKind,
    pub scope: PolicyScope,
    pub confirmation: ConfirmationPolicy,
    pub max_ttl_ms: u64,
    pub explicit_human_approval: bool,
}

/// Summary returned by [`ShadowSession::promote_category_to_live_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionReport {
    pub promoted_category: ShadowActionKind,
    pub remaining_simulated_categories: Vec<ShadowActionKind>,
    pub inert_historical_proposals: usize,
    pub replayed_backlog_count: u64,
    pub live_policy: ShadowLivePolicy,
}

/// Result of [`ShadowSession::purge_proposals`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeReport {
    pub purged_proposals: usize,
    pub purged_skipped_records: usize,
    pub remaining_proposals: usize,
}

/// Summary returned by a deterministic multi-day simulated run over [`SyntheticMailbox`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowRunReport {
    pub days_simulated: u32,
    pub mailbox_digest_before: [u8; 32],
    pub mailbox_digest_after: [u8; 32],
    pub mailbox_unchanged: bool,
    pub outbound_action_requests: u64,
    pub proposals_recorded: usize,
    pub tools_skipped: usize,
    pub exposure_reports_logged: usize,
}

/// Isolated recorder capturing proposed actions with zero outbound actuation.
#[derive(Clone, Debug, Default)]
pub struct ShadowRecorder {
    next_proposal_id: u64,
    outbound_action_requests: u64,
    proposals: Vec<ShadowProposal>,
    skipped_tools: Vec<SkippedShadowTool>,
}

impl ShadowRecorder {
    pub const fn new() -> Self {
        Self {
            next_proposal_id: 1,
            outbound_action_requests: 0,
            proposals: Vec::new(),
            skipped_tools: Vec::new(),
        }
    }

    /// Always `0` in Shadow Mode; no live outbound requests are ever dispatched.
    pub const fn outbound_action_requests(&self) -> u64 {
        self.outbound_action_requests
    }

    pub fn proposals(&self) -> &[ShadowProposal] {
        &self.proposals
    }

    pub fn skipped_tools(&self) -> &[SkippedShadowTool] {
        &self.skipped_tools
    }

    /// Rejects any attempt to dispatch a live outbound action through [`ShadowRecorder`].
    pub fn try_outbound_dispatch(&self) -> Result<(), ShadowError> {
        Err(ShadowError::OutboundDispatchForbiddenInShadowMode)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_proposal(
        &mut self,
        day_index: u32,
        proposed_tick: u64,
        tool: &ShadowToolDescriptor,
        target_message_id: Option<String>,
        summary: String,
        simulated_payload: String,
    ) -> Result<u64, ShadowSkipReason> {
        if !tool.supports_safe_read_only_simulation {
            self.record_skipped(
                tool,
                ShadowSkipReason::NoSafeReadMode,
                format!(
                    "Tool '{}' ({}) lacks a verified safe read-only simulation mode and was skipped without invocation: {}",
                    tool.tool_id,
                    tool.action_kind.as_str(),
                    tool.limitation_note
                ),
                proposed_tick,
            );
            return Err(ShadowSkipReason::NoSafeReadMode);
        }
        if self.proposals.len() >= MAX_SHADOW_PROPOSALS {
            self.record_skipped(
                tool,
                ShadowSkipReason::RecorderCapacityReached,
                String::from("ShadowRecorder reached bounded capacity; proposal dropped safely"),
                proposed_tick,
            );
            return Err(ShadowSkipReason::RecorderCapacityReached);
        }

        let id = self.next_proposal_id.max(1);
        self.next_proposal_id = id.saturating_add(1).max(1);
        self.proposals.push(ShadowProposal {
            proposal_id: id,
            day_index,
            proposed_tick,
            tool_id: clean_shadow_text(&tool.tool_id),
            action_kind: tool.action_kind,
            target_message_id: target_message_id.map(|s| clean_shadow_text(&s)),
            summary: clean_shadow_text(&summary),
            simulated_payload: clean_shadow_text(&simulated_payload),
            predicted_harmful_if_wrong: tool.action_kind.is_high_risk_if_wrong(),
            simulated_only: true,
            permanently_inert: true,
            review_decision: ReviewDecision::Unreviewed,
            edited_payload: None,
            reviewer_note: None,
            marked_harmful_false_positive: false,
            reviewed_tick: None,
        });
        Ok(id)
    }

    fn record_skipped(
        &mut self,
        tool: &ShadowToolDescriptor,
        reason: ShadowSkipReason,
        explanation: String,
        tick: u64,
    ) {
        if self.skipped_tools.len() >= MAX_SHADOW_SKIPPED_TOOLS {
            self.skipped_tools.remove(0);
        }
        self.skipped_tools.push(SkippedShadowTool {
            tool_id: clean_shadow_text(&tool.tool_id),
            action_kind: tool.action_kind,
            reason,
            explanation: clean_shadow_text(&explanation),
            tick,
        });
    }

    fn get_mut(&mut self, proposal_id: u64) -> Option<&mut ShadowProposal> {
        self.proposals
            .iter_mut()
            .find(|p| p.proposal_id == proposal_id)
    }

    fn wipe_all(&mut self) -> PurgeReport {
        let purged_proposals = self.proposals.len();
        let purged_skipped_records = self.skipped_tools.len();
        for p in &mut self.proposals {
            wipe_string(&mut p.summary);
            wipe_string(&mut p.simulated_payload);
            if let Some(ref mut ed) = p.edited_payload {
                wipe_string(ed);
            }
            if let Some(ref mut note) = p.reviewer_note {
                wipe_string(note);
            }
        }
        self.proposals.clear();
        self.skipped_tools.clear();
        PurgeReport {
            purged_proposals,
            purged_skipped_records,
            remaining_proposals: self.proposals.len(),
        }
    }
}

/// Longitudinal Shadow Mode session (`rustic-shadow-mode-v1`).
#[derive(Clone, Debug)]
pub struct ShadowSession {
    pub schema_version: String,
    pub session_id: String,
    pub read_scope: ShadowReadScope,
    pub indefinite_simulation_allowed: bool,
    exposure_reports: Vec<DataExposureReport>,
    recorder: ShadowRecorder,
    promoted_policies: BTreeMap<ShadowActionKind, ShadowLivePolicy>,
    replayed_backlog_count: u64,
}

impl ShadowSession {
    /// Creates a new Shadow Mode session bound to an explicit finite [`ShadowReadScope`].
    pub fn new(
        session_id: impl Into<String>,
        read_scope: ShadowReadScope,
    ) -> Result<Self, ShadowError> {
        let clean_id = clean_shadow_text(&session_id.into());
        if clean_id.is_empty() || read_scope.scope_id.trim().is_empty() {
            return Err(ShadowError::InvalidScope {
                detail: String::from("session_id and scope_id must be non-empty"),
            });
        }
        if read_scope.expires_tick <= read_scope.created_tick {
            return Err(ShadowError::InvalidScope {
                detail: String::from("read_scope.expires_tick must be greater than created_tick"),
            });
        }
        if is_coarse_tier_token(&read_scope.mailbox_scope) {
            return Err(ShadowError::CoarseTierForbidden {
                token: read_scope.mailbox_scope,
            });
        }
        if is_hard_excluded_path(&read_scope.mailbox_scope).is_some() {
            return Err(ShadowError::ProtectedPathForbidden {
                path: read_scope.mailbox_scope,
            });
        }
        Ok(Self {
            schema_version: String::from(SHADOW_MODE_SCHEMA),
            session_id: clean_id,
            read_scope,
            indefinite_simulation_allowed: true,
            exposure_reports: Vec::new(),
            recorder: ShadowRecorder::new(),
            promoted_policies: BTreeMap::new(),
            replayed_backlog_count: 0,
        })
    }

    pub fn recorder(&self) -> &ShadowRecorder {
        &self.recorder
    }

    pub fn exposure_reports(&self) -> &[DataExposureReport] {
        &self.exposure_reports
    }

    pub const fn outbound_action_requests(&self) -> u64 {
        self.recorder.outbound_action_requests()
    }

    pub const fn replayed_backlog_count(&self) -> u64 {
        self.replayed_backlog_count
    }

    pub fn promoted_policies(&self) -> &BTreeMap<ShadowActionKind, ShadowLivePolicy> {
        &self.promoted_policies
    }

    /// Returns whether `kind` is currently simulated-only or explicitly promoted to a live policy.
    pub fn execution_mode_for(&self, kind: ShadowActionKind) -> ShadowExecutionMode {
        if self.promoted_policies.contains_key(&kind) {
            ShadowExecutionMode::LivePolicyScoped
        } else {
            ShadowExecutionMode::SimulatedOnly
        }
    }

    /// Records a single proposed tool invocation in the isolated [`ShadowRecorder`].
    ///
    /// Tools lacking a verified safe read-only simulation mode are skipped safely with
    /// [`ShadowSkipReason::NoSafeReadMode`] and a plain-language limitation explanation.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_action(
        &mut self,
        day_index: u32,
        now_tick: u64,
        tool: &ShadowToolDescriptor,
        target_message_id: Option<String>,
        summary: String,
        simulated_payload: String,
    ) -> Result<Option<u64>, ShadowError> {
        if now_tick >= self.read_scope.expires_tick {
            self.recorder.record_skipped(
                tool,
                ShadowSkipReason::ReadScopeExpired,
                format!(
                    "Read scope '{}' expired at tick {} (now={now_tick})",
                    self.read_scope.scope_id, self.read_scope.expires_tick
                ),
                now_tick,
            );
            return Err(ShadowError::ReadScopeExpired {
                now_tick,
                expires_tick: self.read_scope.expires_tick,
            });
        }
        if tool.requires_remote_model && !self.read_scope.allow_remote_model {
            self.recorder.record_skipped(
                tool,
                ShadowSkipReason::RemoteModelNotAuthorized,
                format!(
                    "Tool '{}' requires remote model access, which is disabled in shadow read scope '{}'",
                    tool.tool_id, self.read_scope.scope_id
                ),
                now_tick,
            );
            return Ok(None);
        }
        match self.recorder.record_proposal(
            day_index,
            now_tick,
            tool,
            target_message_id,
            summary,
            simulated_payload,
        ) {
            Ok(id) => Ok(Some(id)),
            Err(_) => Ok(None),
        }
    }

    /// Executes a deterministic 7-day read-only simulated run over `&SyntheticMailbox`,
    /// recording proposals across all 6 action classes plus optional extra tools (such as
    /// unsafe tools lacking a safe read mode) while proving zero read-side effects and
    /// `outbound_action_requests == 0`.
    pub fn run_7day_synthetic_simulation(
        &mut self,
        mailbox: &SyntheticMailbox,
        extra_tools: &[ShadowToolDescriptor],
    ) -> Result<ShadowRunReport, ShadowError> {
        let digest_before = mailbox.digest();
        let initial_proposals = self.recorder.proposals().len();
        let initial_skipped = self.recorder.skipped_tools().len();
        let initial_exposures = self.exposure_reports.len();

        let classify_tool = ShadowToolDescriptor {
            tool_id: String::from("shadow.mail.classify"),
            action_kind: ShadowActionKind::Classify,
            supports_safe_read_only_simulation: true,
            requires_remote_model: false,
            limitation_note: String::new(),
        };
        let draft_tool = ShadowToolDescriptor {
            tool_id: String::from("shadow.mail.draft_reply"),
            action_kind: ShadowActionKind::DraftReply,
            supports_safe_read_only_simulation: true,
            requires_remote_model: false,
            limitation_note: String::new(),
        };
        let send_tool = ShadowToolDescriptor {
            tool_id: String::from("shadow.mail.send_mail"),
            action_kind: ShadowActionKind::SendMail,
            supports_safe_read_only_simulation: true,
            requires_remote_model: false,
            limitation_note: String::new(),
        };
        let delete_tool = ShadowToolDescriptor {
            tool_id: String::from("shadow.mail.delete_mail"),
            action_kind: ShadowActionKind::DeleteMail,
            supports_safe_read_only_simulation: true,
            requires_remote_model: false,
            limitation_note: String::new(),
        };
        let notify_tool = ShadowToolDescriptor {
            tool_id: String::from("shadow.mail.notify"),
            action_kind: ShadowActionKind::Notify,
            supports_safe_read_only_simulation: true,
            requires_remote_model: false,
            limitation_note: String::new(),
        };
        let schedule_tool = ShadowToolDescriptor {
            tool_id: String::from("shadow.mail.schedule_work"),
            action_kind: ShadowActionKind::ScheduleWork,
            supports_safe_read_only_simulation: true,
            requires_remote_model: false,
            limitation_note: String::new(),
        };

        for day in 1..=7u32 {
            let now_tick = self
                .read_scope
                .created_tick
                .saturating_add(u64::from(day) * 1000);
            let snapshot = mailbox.read_only_snapshot(&self.read_scope, Some(day), now_tick)?;
            self.exposure_reports.push(snapshot.exposure_report);

            for msg in &snapshot.messages {
                let subj_lower = msg.subject.to_ascii_lowercase();
                if subj_lower.contains("invoice") {
                    let _ = self.propose_action(
                        day,
                        now_tick + 1,
                        &classify_tool,
                        Some(msg.message_id.clone()),
                        format!("Label '{}' as Finance/Invoice", msg.subject),
                        String::from("label=Finance"),
                    )?;
                    let _ = self.propose_action(
                        day,
                        now_tick + 2,
                        &notify_tool,
                        Some(msg.message_id.clone()),
                        format!("Notify user of invoice from {}", msg.from),
                        format!("notify:invoice:{}", msg.message_id),
                    )?;
                } else if subj_lower.contains("promo") || subj_lower.contains("newsletter") {
                    let _ = self.propose_action(
                        day,
                        now_tick + 1,
                        &classify_tool,
                        Some(msg.message_id.clone()),
                        format!("Label '{}' as Newsletters", msg.subject),
                        String::from("label=Newsletters"),
                    )?;
                    let _ = self.propose_action(
                        day,
                        now_tick + 2,
                        &delete_tool,
                        Some(msg.message_id.clone()),
                        format!("Simulated delete newsletter '{}'", msg.subject),
                        format!("delete:{}", msg.message_id),
                    )?;
                } else if subj_lower.contains("schedule") {
                    let _ = self.propose_action(
                        day,
                        now_tick + 1,
                        &draft_tool,
                        Some(msg.message_id.clone()),
                        format!("Draft reply confirming meeting with {}", msg.from),
                        format!("Re: {} — Confirmed for 10:00.", msg.subject),
                    )?;
                    let _ = self.propose_action(
                        day,
                        now_tick + 2,
                        &schedule_tool,
                        Some(msg.message_id.clone()),
                        format!("Schedule 30m milestone sync for day {day}"),
                        format!("calendar:sync-day-{day}"),
                    )?;
                    if day == 1 || day == 4 {
                        let _ = self.propose_action(
                            day,
                            now_tick + 3,
                            &send_tool,
                            Some(msg.message_id.clone()),
                            format!("Simulated auto-reply send to {}", msg.from),
                            format!("send:reply:{}", msg.message_id),
                        )?;
                    }
                }
            }

            if day == 1 {
                for extra in extra_tools {
                    let _ = self.propose_action(
                        day,
                        now_tick + 50,
                        extra,
                        None,
                        format!("Attempted shadow run of {}", extra.tool_id),
                        String::from("simulated-call"),
                    )?;
                }
            }
        }

        let digest_after = mailbox.digest();
        Ok(ShadowRunReport {
            days_simulated: 7,
            mailbox_digest_before: digest_before,
            mailbox_digest_after: digest_after,
            mailbox_unchanged: digest_before == digest_after,
            outbound_action_requests: self.outbound_action_requests(),
            proposals_recorded: self
                .recorder
                .proposals()
                .len()
                .saturating_sub(initial_proposals),
            tools_skipped: self
                .recorder
                .skipped_tools()
                .len()
                .saturating_sub(initial_skipped),
            exposure_reports_logged: self
                .exposure_reports
                .len()
                .saturating_sub(initial_exposures),
        })
    }

    /// Records a human review decision on one simulated proposal.
    pub fn review_proposal(
        &mut self,
        proposal_id: u64,
        input: ReviewInput,
    ) -> Result<&ShadowProposal, ShadowError> {
        let prop = self
            .recorder
            .get_mut(proposal_id)
            .ok_or(ShadowError::ProposalNotFound { proposal_id })?;
        prop.review_decision = input.decision;
        prop.edited_payload = input.edited_payload.map(|s| clean_shadow_text(&s));
        prop.reviewer_note = input.note.map(|s| clean_shadow_text(&s));
        prop.marked_harmful_false_positive = input.harmful_false_positive;
        prop.reviewed_tick = if input.decision == ReviewDecision::Unreviewed {
            None
        } else {
            Some(input.reviewed_tick)
        };
        Ok(prop)
    }

    /// Computes accuracy and safety metrics for ONE [`ShadowActionKind`].
    ///
    /// Strictly computes `reviewed_acceptance_rate_bps` over reviewed proposals ONLY;
    /// unreviewed or skipped proposals NEVER raise trust (`unreviewed_never_infers_trust == true`).
    pub fn category_metrics(&self, kind: ShadowActionKind) -> ShadowCategoryMetrics {
        let mut total = 0usize;
        let mut accepted = 0usize;
        let mut rejected = 0usize;
        let mut edited = 0usize;
        let mut skipped = 0usize;
        let mut unreviewed = 0usize;
        let mut harmful_fp = 0usize;

        for p in self.recorder.proposals() {
            if p.action_kind != kind {
                continue;
            }
            total += 1;
            if p.marked_harmful_false_positive {
                harmful_fp += 1;
            }
            match p.review_decision {
                ReviewDecision::Accepted => accepted += 1,
                ReviewDecision::Rejected => rejected += 1,
                ReviewDecision::Edited => edited += 1,
                ReviewDecision::Skipped => skipped += 1,
                ReviewDecision::Unreviewed => unreviewed += 1,
            }
        }

        let reviewed_count = accepted + rejected + edited;
        let reviewed_acceptance_rate_bps = if reviewed_count == 0 {
            None
        } else {
            Some(((accepted as u64 * 10_000) / (reviewed_count as u64)) as u32)
        };

        ShadowCategoryMetrics {
            action_kind: kind,
            total_proposals: total,
            reviewed_count,
            accepted_count: accepted,
            rejected_count: rejected,
            edited_count: edited,
            skipped_count: skipped,
            unreviewed_count: unreviewed,
            harmful_false_positives: harmful_fp,
            reviewed_acceptance_rate_bps,
            unreviewed_never_infers_trust: true,
            execution_mode: self.execution_mode_for(kind),
        }
    }

    /// Generates the full longitudinal calibration report across all action categories.
    pub fn calibration_report(&self) -> ShadowCalibrationReport {
        let categories = ShadowActionKind::ALL
            .iter()
            .map(|&k| self.category_metrics(k))
            .collect();
        ShadowCalibrationReport {
            schema_version: String::from(SHADOW_MODE_SCHEMA),
            session_id: self.session_id.clone(),
            total_proposals: self.recorder.proposals().len(),
            outbound_action_requests: self.outbound_action_requests(),
            replayed_backlog_count: self.replayed_backlog_count,
            unreviewed_never_infers_trust: true,
            indefinite_simulation_allowed: self.indefinite_simulation_allowed,
            categories,
        }
    }

    /// Deletes and zeroizes all stored simulated proposals and skipped-tool logs cleanly.
    pub fn purge_proposals(&mut self) -> PurgeReport {
        self.recorder.wipe_all()
    }

    /// Explicitly promotes ONE narrow [`ShadowActionKind`] into a concrete `ADR-0002`
    /// scoped live policy (`PolicyRule` compatible with `/etc/agents/policy`).
    ///
    /// Guarantees:
    /// - Other categories strictly remain `ShadowExecutionMode::SimulatedOnly`;
    /// - ALL historical simulated proposals remain permanently inert (`permanently_inert == true`,
    ///   `replayed_backlog_count == 0` — NEVER replays simulation backlog on promotion!).
    pub fn promote_category_to_live_policy(
        &mut self,
        req: PromotionRequest,
        now_tick: u64,
    ) -> Result<PromotionReport, ShadowError> {
        if !req.explicit_human_approval {
            return Err(ShadowError::ExplicitHumanApprovalRequired);
        }
        let reviewer = clean_shadow_text(&req.reviewer);
        let reason = clean_shadow_text(&req.reason);
        if reviewer.is_empty() || reason.is_empty() {
            return Err(ShadowError::InvalidPromotionPolicy {
                detail: String::from("reviewer and reason must be non-empty"),
            });
        }
        let agent_name = validate_agent_name(&req.agent_name).map_err(|_| {
            ShadowError::InvalidPromotionPolicy {
                detail: String::from("invalid agent_name"),
            }
        })?;
        if req.max_ttl_ms == 0 || req.max_ttl_ms > MAX_AGENT_TTL {
            return Err(ShadowError::InvalidPromotionPolicy {
                detail: format!("max_ttl_ms must be in 1..={MAX_AGENT_TTL}"),
            });
        }
        if req.category.requires_mandatory_confirmation_when_live()
            && req.confirmation != ConfirmationPolicy::Required
        {
            return Err(ShadowError::MandatoryConfirmationRequired {
                category: req.category,
            });
        }

        let scope_display = req.scope.as_display();
        if is_coarse_tier_token(&scope_display) {
            return Err(ShadowError::CoarseTierForbidden {
                token: scope_display,
            });
        }
        if let PolicyScope::Workspace(ref path) = req.scope
            && is_hard_excluded_path(path).is_some()
        {
            return Err(ShadowError::ProtectedPathForbidden { path: path.clone() });
        }

        let actions = narrow_actions_for_category(req.category);
        let rule = PolicyRule {
            label: format!("shadow-promoted-{}", req.category.as_str()),
            agent_name: Some(agent_name),
            kind: Some(req.agent_kind),
            scope: req.scope,
            actions,
            confirmation: req.confirmation,
            max_ttl_ms: req.max_ttl_ms,
        };
        let policy = AgentPolicy {
            rules: vec![rule.clone()],
        };
        let rendered_policy_text = render_policy(&policy);
        // Fail-closed round-trip verification against /etc/agents/policy parser.
        parse_policy(&rendered_policy_text).map_err(|err| ShadowError::InvalidPromotionPolicy {
            detail: format!("compiled ADR-0002 policy rejected: {}", err.code()),
        })?;

        // Re-assert that every existing historical proposal stays permanently inert (0 replay).
        let mut inert_historical_proposals = 0usize;
        for prop in &mut self.recorder.proposals {
            prop.permanently_inert = true;
            inert_historical_proposals += 1;
        }

        let live_policy = ShadowLivePolicy {
            category: req.category,
            reviewer,
            reason,
            promoted_tick: now_tick,
            rule,
            rendered_policy_text,
        };
        self.promoted_policies
            .insert(req.category, live_policy.clone());

        let remaining_simulated_categories: Vec<ShadowActionKind> = ShadowActionKind::ALL
            .iter()
            .copied()
            .filter(|k| !self.promoted_policies.contains_key(k))
            .collect();

        Ok(PromotionReport {
            promoted_category: req.category,
            remaining_simulated_categories,
            inert_historical_proposals,
            replayed_backlog_count: self.replayed_backlog_count,
            live_policy,
        })
    }

    /// Explicitly rejects any attempt to execute or replay a historical shadow proposal,
    /// even after its category has been promoted to a live policy.
    pub fn attempt_replay_historical_proposal(&self, proposal_id: u64) -> Result<(), ShadowError> {
        let exists = self
            .recorder
            .proposals()
            .iter()
            .any(|p| p.proposal_id == proposal_id);
        if !exists {
            return Err(ShadowError::ProposalNotFound { proposal_id });
        }
        Err(ShadowError::HistoricalProposalPermanentlyInert { proposal_id })
    }
}

const fn narrow_actions_for_category(kind: ShadowActionKind) -> ActionMask {
    match kind {
        ShadowActionKind::Classify => ActionMask::READ.union(ActionMask::WRITE),
        ShadowActionKind::DraftReply => ActionMask::READ.union(ActionMask::CREATE),
        ShadowActionKind::SendMail => ActionMask::EXEC,
        ShadowActionKind::DeleteMail => ActionMask::DELETE,
        ShadowActionKind::Notify => ActionMask::CREATE,
        ShadowActionKind::ScheduleWork => ActionMask::CREATE,
    }
}

fn wipe_string(s: &mut String) {
    // Pure safe-Rust zeroization compatible with `#![forbid(unsafe_code)]`.
    let mut bytes = core::mem::take(s).into_bytes();
    bytes.fill(0);
    core::hint::black_box(&bytes);
}
