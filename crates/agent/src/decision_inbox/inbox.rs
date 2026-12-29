// SPDX-License-Identifier: Apache-2.0
//! Core [`DecisionInbox`] state machine for `#295`: submission, deduplication, `ADR-0002` /
//! `ADR-0007` routing, grouping (zero bulk-grant merge), deferral, monotonic escalation,
//! safe cancellation, race-safe single-winner resolution, idempotent terminal delivery,
//! revision/content drift invalidation, and zero-revived-authority reboot reconciliation.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, ConfirmationPolicy, SubjectId};

use crate::mission::path_within_scope;
use crate::policy::{AgentPolicy, PolicyScope};
use crate::session::AgentKind;

use super::{
    CancelBehavior, DECISION_INBOX_SCHEMA, DecisionChoice, DecisionError, DecisionGroup,
    DecisionRequest, DecisionResolution, DecisionRiskLevel, DecisionRoute, DecisionState,
    GROUPED_NEVER_MERGES_GRANTS, MAX_DECISION_CHOICES, MAX_DECISION_GROUPS, MAX_DECISION_REQUESTS,
    NewDecisionRequestParams, RECOMMENDATION_GRANTS_AUTHORITY, ResponderKind, clean_text,
    compute_decision_content_digest, format_digest_hex, validate_resource_ref,
};

/// Context for validating whether a `PolicyRoutine` decision is covered by an explicit
/// concrete `ADR-0002` [`AgentPolicy`] rule with `ConfirmationPolicy::None`.
#[derive(Clone, Debug)]
pub struct PolicyRoutineCheck<'a> {
    pub policy: &'a AgentPolicy,
    pub actor: &'a str,
    pub actor_kind: AgentKind,
    pub scope: &'a PolicyScope,
    pub action: ActionMask,
}

/// Outcome returned by [`DecisionInbox::submit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitDecisionOutcome {
    pub request_id: u64,
    pub route: DecisionRoute,
    pub deduplicated: bool,
    pub content_digest: [u8; 32],
    pub content_digest_hex: String,
}

/// Input submitted by a reviewer to resolve a pending [`DecisionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveDecisionInput {
    pub request_id: u64,
    pub choice_id: String,
    pub responder: ResponderKind,
    pub observed_revision: String,
    pub observed_content_digest: [u8; 32],
    pub comment: Option<String>,
    /// Explicit guard: if a caller mistakenly tries to rely on `is_recommended` as authority,
    /// the inbox rejects it fail-closed (`RecommendationCannotGrantAuthority`).
    pub rely_on_recommendation_as_authority: bool,
    pub now_tick: u64,
}

/// Outcome returned to the single winning reviewer of [`DecisionInbox::resolve`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionOutcome {
    pub request_id: u64,
    pub winning_choice_id: String,
    pub responder_id: String,
    pub resolved_tick: u64,
    pub recommendation_grants_authority: bool,
    pub blocked_work_unblocked: Vec<String>,
}

/// Outcome returned by [`DecisionInbox::execute_resolved_choice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecuteChoiceReport {
    pub request_id: u64,
    pub executed_choice_id: String,
    pub executed_actions: u64,
    pub skipped_choice_ids: Vec<String>,
}

/// Outcome returned by [`DecisionInbox::deliver_terminal_result`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryResult {
    pub request_id: u64,
    pub state: DecisionState,
    pub winning_choice_id: Option<String>,
    pub was_first_delivery: bool,
    pub delivery_count: u64,
    pub executed_actions: u64,
}

/// Outcome returned by [`DecisionInbox::cancel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelDecisionReport {
    pub request_id: u64,
    pub cancel_behavior: CancelBehavior,
    pub affected_blocked_work: Vec<String>,
    pub executed_actions: u64,
    pub reason: String,
}

/// Summary returned by [`DecisionInbox::reconcile_after_reboot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebootInboxReport {
    pub boot_gen: u64,
    pub preserved_pending: usize,
    pub preserved_terminal: usize,
    pub expired_on_boot: usize,
    /// Structural invariant: strictly `0` grants or approvals revive across reboot.
    pub revived_authority_count: usize,
}

/// Bounded in-memory Unified N-Way Decision Inbox (`#295`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionInbox {
    pub(crate) next_request_id: u64,
    pub(crate) requests: Vec<DecisionRequest>,
    pub(crate) groups: BTreeMap<String, DecisionGroup>,
}

impl Default for DecisionInbox {
    fn default() -> Self {
        Self::new()
    }
}

impl DecisionInbox {
    pub const fn new() -> Self {
        Self {
            next_request_id: 1,
            requests: Vec::new(),
            groups: BTreeMap::new(),
        }
    }

    pub fn requests(&self) -> &[DecisionRequest] {
        &self.requests
    }

    pub fn groups(&self) -> &BTreeMap<String, DecisionGroup> {
        &self.groups
    }

    pub fn get(&self, request_id: u64) -> Option<&DecisionRequest> {
        self.requests.iter().find(|r| r.request_id == request_id)
    }

    fn get_mut(&mut self, request_id: u64) -> Option<&mut DecisionRequest> {
        self.requests
            .iter_mut()
            .find(|r| r.request_id == request_id)
    }

    /// Evaluates the enforced [`DecisionRoute`] for a request, upgrading fail-closed to
    /// [`DecisionRoute::HumanProtected`] whenever human-only choices, high/critical risk,
    /// or missing explicit `ADR-0002` policy coverage applies.
    pub fn classify_route(
        choices: &[DecisionChoice],
        risk_level: DecisionRiskLevel,
        requested: DecisionRoute,
        policy_check: Option<&PolicyRoutineCheck<'_>>,
    ) -> DecisionRoute {
        let any_human_only = choices.iter().any(|c| c.requires_human_only);
        if any_human_only
            || risk_level.requires_human_route()
            || requested == DecisionRoute::HumanProtected
        {
            return DecisionRoute::HumanProtected;
        }
        match requested {
            DecisionRoute::AgentAdvice => DecisionRoute::AgentAdvice,
            DecisionRoute::PolicyRoutine => match policy_check {
                Some(check) if policy_allows_routine(check) => DecisionRoute::PolicyRoutine,
                _ => DecisionRoute::HumanProtected,
            },
            DecisionRoute::HumanProtected => DecisionRoute::HumanProtected,
        }
    }

    /// Submits a typed N-way [`DecisionRequest`], enforcing validation, SHA-256 content
    /// binding, active deduplication, group membership (without grant merging), and routing.
    pub fn submit(
        &mut self,
        params: NewDecisionRequestParams,
        policy: Option<&AgentPolicy>,
    ) -> Result<SubmitDecisionOutcome, DecisionError> {
        if params.origin_subject.pid == 0 {
            return Err(DecisionError::InvalidField {
                detail: String::from("origin_subject.pid must be non-zero"),
            });
        }
        let title = clean_text(&params.title);
        let summary = clean_text(&params.summary);
        let revision_pin = clean_text(&params.revision_pin);
        if title.is_empty() || summary.is_empty() || revision_pin.is_empty() {
            return Err(DecisionError::InvalidField {
                detail: String::from("title, summary, and revision_pin must be non-empty"),
            });
        }
        if params.deadline_tick <= params.created_tick {
            return Err(DecisionError::InvalidDeadline);
        }
        if params.choices.len() < 2 {
            return Err(DecisionError::TooFewChoices);
        }
        if params.choices.len() > MAX_DECISION_CHOICES {
            return Err(DecisionError::TooManyChoices);
        }

        let mut cleaned_choices = Vec::with_capacity(params.choices.len());
        for ch in &params.choices {
            let cid = clean_text(&ch.choice_id);
            let label = clean_text(&ch.label);
            let consequences = clean_text(&ch.consequences);
            if cid.is_empty() || label.is_empty() || consequences.is_empty() {
                return Err(DecisionError::InvalidField {
                    detail: String::from("choice_id, label, and consequences must be non-empty"),
                });
            }
            if cleaned_choices
                .iter()
                .any(|existing: &DecisionChoice| existing.choice_id == cid)
            {
                return Err(DecisionError::DuplicateChoiceId { choice_id: cid });
            }
            cleaned_choices.push(DecisionChoice {
                choice_id: cid,
                label,
                consequences,
                is_recommended: ch.is_recommended,
                requires_human_only: ch.requires_human_only,
            });
        }

        let mut affected_resources = Vec::with_capacity(params.affected_resources.len());
        for raw_res in &params.affected_resources {
            let clean_res = validate_resource_ref(raw_res)?;
            if !affected_resources.contains(&clean_res) {
                affected_resources.push(clean_res);
            }
        }
        let evidence_refs = clean_unique_list(&params.evidence_refs);
        let blocked_work_ids = clean_unique_list(&params.blocked_work_ids);
        let dedup_key = params
            .dedup_key
            .as_deref()
            .map(clean_text)
            .filter(|s| !s.is_empty());

        let content_digest = compute_decision_content_digest(
            params.origin_subject,
            &title,
            &summary,
            &cleaned_choices,
            &affected_resources,
            &revision_pin,
            &params.bound_content,
        );
        let content_digest_hex = format_digest_hex(&content_digest);

        // Deduplicate against active requests sharing dedup_key OR exact (origin, digest, pin).
        if let Some(existing) = self.requests.iter().find(|r| {
            r.state.is_active()
                && ((dedup_key.is_some() && r.dedup_key == dedup_key)
                    || (r.origin_subject == params.origin_subject
                        && r.content_digest == content_digest
                        && r.revision_pin == revision_pin))
        }) {
            return Ok(SubmitDecisionOutcome {
                request_id: existing.request_id,
                route: existing.route,
                deduplicated: true,
                content_digest: existing.content_digest,
                content_digest_hex: existing.content_digest_hex.clone(),
            });
        }

        if self.requests.len() >= MAX_DECISION_REQUESTS {
            return Err(DecisionError::InboxFull);
        }

        let policy_check = match (policy, params.policy_routine_scope.as_ref()) {
            (Some(pol), Some((actor, kind, scope, action))) => Some(PolicyRoutineCheck {
                policy: pol,
                actor: actor.as_str(),
                actor_kind: *kind,
                scope,
                action: *action,
            }),
            _ => None,
        };
        let route = Self::classify_route(
            &cleaned_choices,
            params.risk_level,
            params.requested_route,
            policy_check.as_ref(),
        );

        let group_id = params
            .group_id
            .as_deref()
            .map(clean_text)
            .filter(|s| !s.is_empty());
        if let Some(ref gid) = group_id
            && !self.groups.contains_key(gid)
            && self.groups.len() >= MAX_DECISION_GROUPS
        {
            return Err(DecisionError::GroupLimitExceeded);
        }

        let request_id = self.next_request_id.max(1);
        self.next_request_id = request_id.saturating_add(1).max(1);

        if let Some(ref gid) = group_id {
            let title_fallback = params
                .group_title
                .as_deref()
                .map(clean_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Decision group {gid}"));
            let group = self
                .groups
                .entry(gid.clone())
                .or_insert_with(|| DecisionGroup {
                    group_id: gid.clone(),
                    title: title_fallback,
                    mission_id: params.mission_id,
                    request_ids: Vec::new(),
                    grouped_never_merges_grants: GROUPED_NEVER_MERGES_GRANTS,
                });
            group.grouped_never_merges_grants = GROUPED_NEVER_MERGES_GRANTS;
            if !group.request_ids.contains(&request_id) {
                group.request_ids.push(request_id);
            }
        }

        let req = DecisionRequest {
            schema_version: String::from(DECISION_INBOX_SCHEMA),
            request_id,
            origin_subject: params.origin_subject,
            title,
            summary,
            choices: cleaned_choices,
            evidence_refs,
            affected_resources,
            blocked_work_ids,
            risk_level: params.risk_level,
            route,
            created_tick: params.created_tick,
            deadline_tick: params.deadline_tick,
            allowed_responders: params.allowed_responders,
            cancel_behavior: params.cancel_behavior,
            revision_pin,
            content_digest,
            content_digest_hex: content_digest_hex.clone(),
            group_id,
            dedup_key,
            state: DecisionState::Pending,
            resolution: None,
            recommendation_grants_authority: RECOMMENDATION_GRANTS_AUTHORITY,
            delivery_count: 0,
            executed_actions: 0,
            authority_live: true,
        };
        self.requests.push(req);

        Ok(SubmitDecisionOutcome {
            request_id,
            route,
            deduplicated: false,
            content_digest,
            content_digest_hex,
        })
    }

    /// Structurally forbids bulk-approving a [`DecisionGroup`]; grouped decisions NEVER
    /// merge grants and every request must be individually reviewed and authorized.
    pub fn attempt_bulk_approve_group(
        &mut self,
        group_id: &str,
        _choice_id: &str,
        _responder: &ResponderKind,
    ) -> Result<(), DecisionError> {
        let _ = self.groups.get(group_id);
        Err(DecisionError::BulkGrantMergeForbidden)
    }

    /// Defers an active decision until `until_tick` (strictly before `deadline_tick`).
    pub fn defer(
        &mut self,
        request_id: u64,
        until_tick: u64,
        now_tick: u64,
    ) -> Result<(), DecisionError> {
        let req = self
            .get_mut(request_id)
            .ok_or(DecisionError::RequestNotFound { request_id })?;
        if !req.state.is_active() {
            return Err(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            });
        }
        if req.is_expired_at(now_tick) {
            req.state = DecisionState::Expired;
            req.authority_live = false;
            return Err(DecisionError::TimeoutNeverGrantsAccess);
        }
        if until_tick <= now_tick || until_tick >= req.deadline_tick {
            return Err(DecisionError::InvalidDeadline);
        }
        req.state = DecisionState::Deferred { until_tick };
        Ok(())
    }

    /// Wakes deferred requests whose `until_tick` has arrived and expires overdue requests.
    pub fn tick(&mut self, now_tick: u64) -> (usize, usize) {
        let mut woken = 0usize;
        let mut expired = 0usize;
        for req in &mut self.requests {
            if req.state.is_active() && req.is_expired_at(now_tick) {
                req.state = DecisionState::Expired;
                req.authority_live = false;
                req.executed_actions = 0;
                expired += 1;
                continue;
            }
            if let DecisionState::Deferred { until_tick } = req.state
                && now_tick >= until_tick
            {
                req.state = DecisionState::Pending;
                woken += 1;
            }
        }
        (woken, expired)
    }

    /// Monotonically escalates an active decision to a stricter [`DecisionRoute`].
    /// Never downgrades from `HumanProtected` to `PolicyRoutine` or `AgentAdvice`.
    pub fn escalate(
        &mut self,
        request_id: u64,
        to_route: DecisionRoute,
        reason: &str,
        now_tick: u64,
    ) -> Result<DecisionRoute, DecisionError> {
        let req = self
            .get_mut(request_id)
            .ok_or(DecisionError::RequestNotFound { request_id })?;
        if !req.state.is_active() {
            return Err(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            });
        }
        if req.is_expired_at(now_tick) {
            req.state = DecisionState::Expired;
            req.authority_live = false;
            return Err(DecisionError::TimeoutNeverGrantsAccess);
        }
        if to_route.safety_rank() <= req.route.safety_rank() {
            return Err(DecisionError::RouteDowngradeForbidden);
        }
        let clean_reason = clean_text(reason);
        req.route = to_route;
        req.state = DecisionState::Escalated {
            to_route,
            reason: if clean_reason.is_empty() {
                String::from("escalated for stricter review")
            } else {
                clean_reason
            },
        };
        Ok(to_route)
    }

    /// Invalidates active requests pinned to `resource` when the underlying package set
    /// or draft changes while waiting, returning the invalidated request IDs.
    pub fn invalidate_on_resource_drift(&mut self, resource: &str, new_revision: &str) -> Vec<u64> {
        let clean_rev = clean_text(new_revision);
        let mut invalidated = Vec::new();
        for req in &mut self.requests {
            if req.state.is_active()
                && req.affected_resources.iter().any(|r| r == resource)
                && req.revision_pin != clean_rev
            {
                req.state = DecisionState::Invalidated;
                req.authority_live = false;
                req.executed_actions = 0;
                invalidated.push(req.request_id);
            }
        }
        invalidated
    }

    /// Safely cancels a non-terminal decision without executing any option (`executed_actions == 0`).
    pub fn cancel(
        &mut self,
        request_id: u64,
        caller_subject: SubjectId,
        is_admin: bool,
        reason: &str,
        now_tick: u64,
    ) -> Result<CancelDecisionReport, DecisionError> {
        let req = self
            .get_mut(request_id)
            .ok_or(DecisionError::RequestNotFound { request_id })?;
        if let DecisionState::Resolved = req.state
            && let Some(ref res) = req.resolution
        {
            return Err(DecisionError::AlreadyResolved {
                winning_choice_id: res.winning_choice_id.clone(),
                winning_responder: res.responder_id.clone(),
            });
        }
        if !req.state.is_active() {
            return Err(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            });
        }
        if !is_admin && caller_subject != req.origin_subject {
            return Err(DecisionError::CancelUnauthorized);
        }
        if req.is_expired_at(now_tick) {
            req.state = DecisionState::Expired;
            req.authority_live = false;
            return Err(DecisionError::TimeoutNeverGrantsAccess);
        }
        req.state = DecisionState::Cancelled;
        req.authority_live = false;
        req.executed_actions = 0;
        Ok(CancelDecisionReport {
            request_id: req.request_id,
            cancel_behavior: req.cancel_behavior,
            affected_blocked_work: req.blocked_work_ids.clone(),
            executed_actions: 0,
            reason: clean_text(reason),
        })
    }

    /// Re-authorizes live authority on a pending request after reboot once fresh live grants
    /// have been explicitly verified by the broker.
    pub fn rebind_live_authority_after_reboot(
        &mut self,
        request_id: u64,
        now_tick: u64,
    ) -> Result<(), DecisionError> {
        let req = self
            .get_mut(request_id)
            .ok_or(DecisionError::RequestNotFound { request_id })?;
        if !req.state.is_active() {
            return Err(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            });
        }
        if req.is_expired_at(now_tick) {
            req.state = DecisionState::Expired;
            req.authority_live = false;
            return Err(DecisionError::TimeoutNeverGrantsAccess);
        }
        req.authority_live = true;
        Ok(())
    }

    /// Race-safe single-winner resolution of a [`DecisionRequest`].
    ///
    /// Enforces:
    /// - Recommendation separation (`rely_on_recommendation_as_authority` fails closed);
    /// - Single-winner lock (`AlreadyResolved` when a second reviewer races);
    /// - Finite deadline (`TimeoutNeverGrantsAccess`, `executed_actions == 0`);
    /// - Exact SHA-256 content digest + `revision_pin` binding (`StaleRevisionOrContent`);
    /// - Strict self-approval prohibition (`SelfApprovalForbidden`);
    /// - Route / responder / `ADR-0007` hardware-origin confirmation gates.
    pub fn resolve(
        &mut self,
        input: ResolveDecisionInput,
    ) -> Result<ResolutionOutcome, DecisionError> {
        if input.rely_on_recommendation_as_authority {
            return Err(DecisionError::RecommendationCannotGrantAuthority);
        }
        let req = self
            .get_mut(input.request_id)
            .ok_or(DecisionError::RequestNotFound {
                request_id: input.request_id,
            })?;

        if req.state == DecisionState::Resolved
            && let Some(ref res) = req.resolution
        {
            return Err(DecisionError::AlreadyResolved {
                winning_choice_id: res.winning_choice_id.clone(),
                winning_responder: res.responder_id.clone(),
            });
        }
        if !req.state.is_active() {
            return Err(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            });
        }
        if req.is_expired_at(input.now_tick) {
            req.state = DecisionState::Expired;
            req.authority_live = false;
            req.executed_actions = 0;
            return Err(DecisionError::TimeoutNeverGrantsAccess);
        }
        if !req.authority_live {
            return Err(DecisionError::AuthorityNotLiveAfterReboot);
        }

        let obs_rev = clean_text(&input.observed_revision);
        if obs_rev != req.revision_pin || input.observed_content_digest != req.content_digest {
            req.state = DecisionState::Invalidated;
            req.authority_live = false;
            req.executed_actions = 0;
            return Err(DecisionError::StaleRevisionOrContent);
        }

        let choice_id = clean_text(&input.choice_id);
        let choice = req
            .choices
            .iter()
            .find(|c| c.choice_id == choice_id)
            .cloned()
            .ok_or_else(|| DecisionError::ChoiceNotFound {
                choice_id: choice_id.clone(),
            })?;

        // Strictly forbid self-approval on any restricted, policy, or human-only decision.
        let restricted_or_human = req.route != DecisionRoute::AgentAdvice
            || choice.requires_human_only
            || req.risk_level != DecisionRiskLevel::Low;
        if restricted_or_human && input.responder.subject() == req.origin_subject {
            return Err(DecisionError::SelfApprovalForbidden);
        }

        // Enforce allowed_responders if specified.
        if !req.allowed_responders.is_empty()
            && !req
                .allowed_responders
                .iter()
                .any(|allowed| input.responder.matches_allowed(allowed))
        {
            return Err(DecisionError::UnauthorizedResponder);
        }

        // Enforce route & human-only ADR-0007 hardware confirmation boundaries.
        let hardware_confirmed = match (req.route, choice.requires_human_only, &input.responder) {
            (
                DecisionRoute::HumanProtected,
                _,
                ResponderKind::Human {
                    hardware_confirmed, ..
                },
            )
            | (
                _,
                true,
                ResponderKind::Human {
                    hardware_confirmed, ..
                },
            ) => {
                if !hardware_confirmed {
                    return Err(DecisionError::TrustedPromptHardwareRequired);
                }
                true
            }
            (DecisionRoute::HumanProtected, _, _) | (_, true, _) => {
                return Err(DecisionError::HumanOnlyRequired);
            }
            (DecisionRoute::PolicyRoutine, false, ResponderKind::PolicyEngine { .. }) => false,
            (
                DecisionRoute::PolicyRoutine,
                false,
                ResponderKind::Human {
                    hardware_confirmed, ..
                },
            ) => *hardware_confirmed,
            (DecisionRoute::PolicyRoutine, false, ResponderKind::Agent { .. }) => {
                return Err(DecisionError::UnauthorizedResponder);
            }
            (DecisionRoute::AgentAdvice, false, ResponderKind::Agent { .. }) => false,
            (
                DecisionRoute::AgentAdvice,
                false,
                ResponderKind::Human {
                    hardware_confirmed, ..
                },
            ) => *hardware_confirmed,
            (DecisionRoute::AgentAdvice, false, ResponderKind::PolicyEngine { .. }) => {
                return Err(DecisionError::UnauthorizedResponder);
            }
        };

        let responder_id = input.responder.display_id();
        let comment = input
            .comment
            .as_deref()
            .map(clean_text)
            .filter(|s| !s.is_empty());

        req.state = DecisionState::Resolved;
        req.recommendation_grants_authority = RECOMMENDATION_GRANTS_AUTHORITY;
        req.resolution = Some(DecisionResolution {
            winning_choice_id: choice.choice_id.clone(),
            responder_id: responder_id.clone(),
            responder_subject: input.responder.subject(),
            resolved_tick: input.now_tick,
            hardware_confirmed,
            comment,
            recommendation_grants_authority: RECOMMENDATION_GRANTS_AUTHORITY,
        });

        Ok(ResolutionOutcome {
            request_id: req.request_id,
            winning_choice_id: choice.choice_id,
            responder_id,
            resolved_tick: input.now_tick,
            recommendation_grants_authority: RECOMMENDATION_GRANTS_AUTHORITY,
            blocked_work_unblocked: req.blocked_work_ids.clone(),
        })
    }

    /// Executes the single winning choice of a `Resolved` decision strictly once.
    ///
    /// Guarantees `executed_actions == 1` for the chosen option and `0` for every other option,
    /// failing closed on expired/cancelled/invalidated/rebooted/already-executed requests.
    pub fn execute_resolved_choice(
        &mut self,
        request_id: u64,
        observed_revision: &str,
        observed_content_digest: [u8; 32],
    ) -> Result<ExecuteChoiceReport, DecisionError> {
        let req = self
            .get_mut(request_id)
            .ok_or(DecisionError::RequestNotFound { request_id })?;
        if req.executed_actions > 0 {
            return Err(DecisionError::AlreadyExecuted);
        }
        if !req.authority_live {
            return Err(DecisionError::AuthorityNotLiveAfterReboot);
        }
        if req.state != DecisionState::Resolved {
            return Err(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            });
        }
        if clean_text(observed_revision) != req.revision_pin
            || observed_content_digest != req.content_digest
        {
            req.state = DecisionState::Invalidated;
            req.authority_live = false;
            return Err(DecisionError::StaleRevisionOrContent);
        }
        let winning = req
            .resolution
            .as_ref()
            .map(|r| r.winning_choice_id.clone())
            .ok_or(DecisionError::RequestNotActive {
                state: req.state.as_str(),
            })?;
        req.executed_actions = 1;
        let skipped = req
            .choices
            .iter()
            .filter(|c| c.choice_id != winning)
            .map(|c| c.choice_id.clone())
            .collect();
        Ok(ExecuteChoiceReport {
            request_id: req.request_id,
            executed_choice_id: winning,
            executed_actions: req.executed_actions,
            skipped_choice_ids: skipped,
        })
    }

    /// Delivers the terminal decision result idempotently across retries and reboots.
    ///
    /// Guarantees `delivery_count == 1` regardless of how many times callers retry delivery.
    pub fn deliver_terminal_result(
        &mut self,
        request_id: u64,
    ) -> Result<DeliveryResult, DecisionError> {
        let req = self
            .get_mut(request_id)
            .ok_or(DecisionError::RequestNotFound { request_id })?;
        if !req.state.is_terminal() {
            return Err(DecisionError::NotTerminal);
        }
        let was_first = req.delivery_count == 0;
        if was_first {
            req.delivery_count = 1;
        }
        Ok(DeliveryResult {
            request_id: req.request_id,
            state: req.state.clone(),
            winning_choice_id: req.resolution.as_ref().map(|r| r.winning_choice_id.clone()),
            was_first_delivery: was_first,
            delivery_count: req.delivery_count,
            executed_actions: req.executed_actions,
        })
    }

    /// Reconciles persisted inbox state after a system reboot (`ADR-0002`).
    ///
    /// Clears `authority_live = false` across ALL requests so **zero authority revives**,
    /// expires overdue items cleanly with `executed_actions == 0`, and preserves terminal
    /// delivery counters (`delivery_count <= 1`) so reboot during delivery stays idempotent.
    pub fn reconcile_after_reboot(
        &mut self,
        new_boot_gen: u64,
        now_tick: u64,
    ) -> RebootInboxReport {
        let mut preserved_pending = 0usize;
        let mut preserved_terminal = 0usize;
        let mut expired_on_boot = 0usize;

        for req in &mut self.requests {
            // Structural ADR-0002 guarantee: zero live authority survives reboot.
            req.authority_live = false;
            req.recommendation_grants_authority = RECOMMENDATION_GRANTS_AUTHORITY;

            if req.state.is_active() {
                if req.is_expired_at(now_tick) {
                    req.state = DecisionState::Expired;
                    req.executed_actions = 0;
                    expired_on_boot += 1;
                } else {
                    preserved_pending += 1;
                }
            } else {
                preserved_terminal += 1;
            }
        }
        for group in self.groups.values_mut() {
            group.grouped_never_merges_grants = GROUPED_NEVER_MERGES_GRANTS;
        }

        RebootInboxReport {
            boot_gen: new_boot_gen,
            preserved_pending,
            preserved_terminal,
            expired_on_boot,
            revived_authority_count: 0,
        }
    }
}

fn policy_allows_routine(check: &PolicyRoutineCheck<'_>) -> bool {
    let rules = check.policy.matching_rules(check.actor, check.actor_kind);
    rules.iter().any(|rule| {
        rule.confirmation == ConfirmationPolicy::None
            && rule.actions.contains(check.action)
            && !check.action.is_empty()
            && match (&rule.scope, check.scope) {
                (PolicyScope::Workspace(allowed), PolicyScope::Workspace(target)) => {
                    path_within_scope(target, allowed)
                }
                (PolicyScope::Service(allowed), PolicyScope::Service(target)) => allowed == target,
                _ => false,
            }
    })
}

fn clean_unique_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let clean = clean_text(raw);
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
        }
    }
    out
}
