// SPDX-License-Identifier: Apache-2.0
//! First-party `service:agent` RBus handlers (`#295`, `#259`, `#318`): Unified N-Way
//! Decision Inbox (`decision_submit`, `decision_list`, `decision_resolve`) and Timed Focus
//! (`focus_set`, `focus_summary`). Strictly RAM-only (`ADR-0005`), Clean Edition safe.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    ATTENTION_ROUTER_SCHEMA, AttentionError, AttentionItem, AttentionRouter, CancelBehavior,
    DECISION_INBOX_SCHEMA, DEFAULT_FOCUS_DURATION_TICKS, DecisionError, DecisionInbox,
    DecisionRiskLevel, DecisionRoute, DeliveryDisposition, FocusMode, FocusStartOptions,
    NewDecisionRequestParams, ResolveDecisionInput, ResponderKind, parse_allowed_responders,
    parse_decision_choices_spec, redact_sensitive_text,
};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::contract_schema::{
    encode_str_list, kv, parse_bool_arg, parse_hex_digest32, parse_string_list, parse_u64_arg, sv,
};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};

const DEFAULT_DEADLINE_TICKS: u64 = 30_000;

/// Strictly RAM-only broker runtime state for `#295` Decision Inbox & `#259`/`#318` Focus.
#[derive(Clone, Debug, Default)]
pub(crate) struct DecisionFocusRuntimeState {
    pub(crate) inbox: DecisionInbox,
    pub(crate) router: AttentionRouter,
    pub(crate) next_notice_id: u64,
}

impl DecisionFocusRuntimeState {
    pub fn reset_on_lock(&mut self) {
        self.router.on_lock();
    }
    fn alloc_notice_id(&mut self) -> String {
        self.next_notice_id = self.next_notice_id.saturating_add(1);
        format!("notice-{}", self.next_notice_id)
    }
}

/// Returns the 5 `service:agent` RBus action descriptors for `#295`, `#259`, and `#318`.
pub(crate) fn decision_focus_action_descs() -> Vec<ActionDesc> {
    const SPECS: &[(&str, &str, ActionMask, &str)] = &[
        (
            "decision_submit",
            "Submit N-way DecisionRequest with SHA-256 digest",
            ActionMask::CREATE,
            "title:s:1,summary:s:1,choices:s:1,revision_pin:s:0,content:s:0,risk_level:s:0,route:s:0,deadline_ticks:u:0,affected_resources:s:0,evidence_refs:s:0,blocked_work_ids:s:0,allowed_responders:s:0,cancel_behavior:s:0,group_id:s:0,group_title:s:0,mission_id:u:0,dedup_key:s:0",
        ),
        (
            "decision_list",
            "List Decision Inbox requests and groups",
            ActionMask::READ,
            "request_id:u:0,state:s:0,group_id:s:0",
        ),
        (
            "decision_resolve",
            "Resolve, defer, escalate, or cancel a decision",
            ActionMask::WRITE,
            "request_id:u:1,choice_id:s:0,action:s:0,observed_revision:s:0,observed_content_digest:s:0,hardware_confirmed:b:0,comment:s:0,defer_until_tick:u:0,escalate_route:s:0,rely_on_recommendation_as_authority:b:0",
        ),
        (
            "focus_set",
            "Configure FocusMode or route a focus notice",
            ActionMask::WRITE,
            "mode:s:1,duration_ticks:u:0,project_id:s:0,urgent_contacts:s:0,user_alert_classes:s:0,end_early:b:0,reason:s:0,notice_title:s:0,notice_preview:s:0,notice_kind:s:0,sender_contact:s:0,alert_class:s:0,dedup_key:s:0",
        ),
        (
            "focus_summary",
            "Inspect live focus state or HandoffSummary",
            ActionMask::READ,
            "finalize_if_expired:b:0,model_context:b:0",
        ),
    ];
    SPECS
        .iter()
        .map(|&(n, d, required_action, raw)| ActionDesc {
            name: String::from(n),
            description: String::from(d),
            required_action,
            params: raw
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|tok| {
                    let mut it = tok.split(':');
                    let k = it.next().unwrap_or("");
                    let kind = match it.next().unwrap_or("s") {
                        "u" => ParamType::U64,
                        "b" => ParamType::Bool,
                        _ => ParamType::Str,
                    };
                    ParamDesc {
                        name: String::from(k),
                        kind,
                        required: it.next() == Some("1"),
                        description: String::from(k),
                    }
                })
                .collect(),
        })
        .collect()
}

fn dec_err(e: DecisionError) -> ExecFailure {
    ExecFailure::with_detail(e.rbus_error(), e.code())
}
fn att_err(e: AttentionError) -> ExecFailure {
    ExecFailure::with_detail(e.rbus_error(), e.code())
}
fn opt_s(req: &CallRequest, k: &str) -> Result<Option<String>, ExecFailure> {
    match req.arg(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok((!s.is_empty()).then(|| s.clone())),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_arg")),
    }
}
fn opt_e<T>(req: &CallRequest, k: &str, d: T, f: fn(&str) -> Option<T>) -> Result<T, ExecFailure> {
    let Some(raw) = optional_str_arg(req, k)? else {
        return Ok(d);
    };
    f(raw).ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_enum_arg"))
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_agent_decision_submit(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let rev = opt_s(req, "revision_pin")?.unwrap_or_else(|| String::from("rev-1"));
        let ttl = parse_u64_arg(req, "deadline_ticks")?.unwrap_or(DEFAULT_DEADLINE_TICKS);
        let choices =
            parse_decision_choices_spec(require_str_arg(req, "choices")?).map_err(dec_err)?;
        let title = String::from(require_str_arg(req, "title")?);
        let sum = String::from(require_str_arg(req, "summary")?);
        let mut p = NewDecisionRequestParams::new(
            caller.subject,
            title,
            sum,
            choices,
            rev.clone(),
            tick,
            tick.saturating_add(ttl),
        );
        p.evidence_refs = parse_string_list(req, "evidence_refs")?;
        p.affected_resources = parse_string_list(req, "affected_resources")?;
        p.blocked_work_ids = parse_string_list(req, "blocked_work_ids")?;
        p.risk_level = opt_e(req, "risk_level", p.risk_level, DecisionRiskLevel::parse)?;
        p.requested_route = opt_e(req, "route", p.requested_route, DecisionRoute::parse)?;
        p.cancel_behavior = opt_e(
            req,
            "cancel_behavior",
            p.cancel_behavior,
            CancelBehavior::parse,
        )?;
        let toks = parse_string_list(req, "allowed_responders")?;
        p.allowed_responders = parse_allowed_responders(&toks).map_err(dec_err)?;
        p.bound_content = optional_str_arg(req, "content")?.unwrap_or("").into();
        p.group_id = opt_s(req, "group_id")?;
        p.group_title = opt_s(req, "group_title")?;
        p.mission_id = parse_u64_arg(req, "mission_id")?;
        p.dedup_key = opt_s(req, "dedup_key")?;
        let inbox = &mut self.contracts.decision_focus.inbox;
        let out = inbox.submit(p, None).map_err(dec_err)?;
        let n = inbox
            .get(out.request_id)
            .map_or(0, |r| r.choices.len() as u64);
        let map = Value::Map(vec![
            kv("schema_version", sv(DECISION_INBOX_SCHEMA)),
            kv("request_id", Value::U64(out.request_id)),
            kv("origin_pid", Value::U64(caller.subject.pid)),
            kv("route", sv(out.route.as_str())),
            kv("state", sv("pending")),
            kv("revision_pin", sv(&rev)),
            kv("content_digest", sv(&out.content_digest_hex)),
            kv("deduplicated", Value::Bool(out.deduplicated)),
            kv("choice_count", Value::U64(n)),
            kv("recommendation_grants_authority", Value::Bool(false)),
        ]);
        Ok((None, map, format!("decision:{}", out.request_id)))
    }

    pub(crate) fn exec_agent_decision_list(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let _ = self.contracts.decision_focus.inbox.tick(tick);
        let fid = parse_u64_arg(req, "request_id")?;
        let fst = optional_str_arg(req, "state")?;
        let fgrp = optional_str_arg(req, "group_id")?;
        let locked = self.session_locked;
        let inbox = &self.contracts.decision_focus.inbox;
        let mut reqs = Vec::new();
        for d in inbox.requests() {
            if !(caller.is_admin || d.origin_subject == caller.subject)
                || !fid.is_none_or(|id| d.request_id == id)
                || !fst.is_none_or(|st| st == "all" || d.state.as_str() == st)
                || !fgrp.is_none_or(|g| d.group_id.as_deref() == Some(g))
            {
                continue;
            }
            let title = if locked {
                sv("[locked]")
            } else {
                sv(&redact_sensitive_text(&d.title))
            };
            let sum = if locked {
                sv("[locked]")
            } else {
                sv(&redact_sensitive_text(&d.summary))
            };
            reqs.push(Value::Map(vec![
                kv("request_id", Value::U64(d.request_id)),
                kv("origin_pid", Value::U64(d.origin_subject.pid)),
                kv("title", title),
                kv("summary", sum),
                kv("route", sv(d.route.as_str())),
                kv("state", sv(d.state.as_str())),
                kv("revision_pin", sv(&d.revision_pin)),
                kv("content_digest", sv(&d.content_digest_hex)),
                kv("executed_actions", Value::U64(d.executed_actions)),
                kv("delivery_count", Value::U64(d.delivery_count)),
                kv("recommendation_grants_authority", Value::Bool(false)),
            ]));
        }
        let mut groups = Vec::new();
        for g in inbox.groups().values() {
            let nm = Value::Bool(g.grouped_never_merges_grants);
            let cnt = Value::U64(g.request_ids.len() as u64);
            groups.push(Value::Map(vec![
                kv("group_id", sv(&g.group_id)),
                kv("count", cnt),
                kv("grouped_never_merges_grants", nm),
            ]));
        }
        let map = Value::Map(vec![
            kv("schema_version", sv(DECISION_INBOX_SCHEMA)),
            kv("locked", Value::Bool(locked)),
            kv("count", Value::U64(reqs.len() as u64)),
            kv("requests", Value::List(reqs)),
            kv("groups", Value::List(groups)),
        ]);
        Ok((None, map, String::from("service:agent")))
    }

    pub(crate) fn exec_agent_decision_resolve(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let rid = parse_u64_arg(req, "request_id")?
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_request_id"))?;
        let action = optional_str_arg(req, "action")?.unwrap_or("resolve");
        let comment = opt_s(req, "comment")?;
        let inbox = &mut self.contracts.decision_focus.inbox;
        let lbl = format!("decision:{rid}");
        let mut p = vec![kv("request_id", Value::U64(rid))];
        match action {
            "cancel" => {
                let r = comment.as_deref().unwrap_or("cancelled");
                let c = inbox
                    .cancel(rid, caller.subject, caller.is_admin, r, tick)
                    .map_err(dec_err)?;
                let d = inbox.deliver_terminal_result(rid).map_err(dec_err)?;
                p.extend([
                    kv("state", sv("cancelled")),
                    kv("executed_actions", Value::U64(c.executed_actions)),
                    kv("delivery_count", Value::U64(d.delivery_count)),
                ]);
                return Ok((None, Value::Map(p), lbl));
            }
            "defer" => {
                let u = parse_u64_arg(req, "defer_until_tick")?.ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "missing_defer_tick")
                })?;
                inbox.defer(rid, u, tick).map_err(dec_err)?;
                p.extend([kv("state", sv("deferred")), kv("until_tick", Value::U64(u))]);
                return Ok((None, Value::Map(p), lbl));
            }
            "escalate" => {
                let t = DecisionRoute::HumanProtected;
                let r = comment.as_deref().unwrap_or("escalated");
                let nr = inbox.escalate(rid, t, r, tick).map_err(dec_err)?;
                p.extend([kv("state", sv("escalated")), kv("route", sv(nr.as_str()))]);
                return Ok((None, Value::Map(p), lbl));
            }
            "resolve" => {}
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_decision_action",
                ));
            }
        }
        let choice_id = String::from(require_str_arg(req, "choice_id")?);
        let (pin_rev, pin_dig) = inbox
            .get(rid)
            .map(|r| (r.revision_pin.clone(), r.content_digest))
            .ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "decision_request_not_found")
            })?;
        let obs_rev = opt_s(req, "observed_revision")?.unwrap_or(pin_rev);
        let obs_dig = match optional_str_arg(req, "observed_content_digest")? {
            Some(hex) => parse_hex_digest32(hex)?,
            None => pin_dig,
        };
        let u = if self.active_user.is_empty() {
            "admin"
        } else {
            &self.active_user
        };
        let responder = if caller.is_admin {
            ResponderKind::Human {
                principal: String::from(u),
                subject: caller.subject,
                hardware_confirmed: parse_bool_arg(req, "hardware_confirmed", true)?,
            }
        } else {
            ResponderKind::Agent {
                actor: format!("pid-{}", caller.subject.pid),
                subject: caller.subject,
                kind: rustic_agent::AgentKind::ExternalMcp,
            }
        };
        let rely = parse_bool_arg(req, "rely_on_recommendation_as_authority", false)?;
        let inp = ResolveDecisionInput {
            request_id: rid,
            choice_id,
            responder,
            observed_revision: obs_rev.clone(),
            observed_content_digest: obs_dig,
            comment,
            rely_on_recommendation_as_authority: rely,
            now_tick: tick,
        };
        let out = inbox.resolve(inp).map_err(dec_err)?;
        let ex = inbox
            .execute_resolved_choice(rid, &obs_rev, obs_dig)
            .map_err(dec_err)?;
        let dl = inbox.deliver_terminal_result(rid).map_err(dec_err)?;
        p.extend([
            kv("state", sv("resolved")),
            kv("selected_choice_id", sv(&out.winning_choice_id)),
            kv("executed_actions", Value::U64(ex.executed_actions)),
            kv("delivery_count", Value::U64(dl.delivery_count)),
            kv("recommendation_grants_authority", Value::Bool(false)),
        ]);
        Ok((None, Value::Map(p), lbl))
    }

    fn focus_map(&self, tick: u64, disp: Value, bp_v: Value, imm: bool) -> Value {
        let r = &self.contracts.decision_focus.router;
        let s = r.session();
        let locked = self.session_locked || r.preview_cleared_on_lock();
        let mut previews = Vec::new();
        for e in r.queued_entries() {
            if !locked && !e.item.private_preview.is_empty() {
                previews.push(e.item.private_preview.clone());
            }
        }
        let bp = r
            .immediate_delivered()
            .iter()
            .filter(|x| x.1.is_some())
            .count() as u64;
        let cleared = r.preview_cleared_on_lock();
        Value::Map(vec![
            kv("schema_version", sv(ATTENTION_ROUTER_SCHEMA)),
            kv("mode", sv(s.mode.as_str())),
            kv("active", Value::Bool(s.active)),
            kv("ends_tick", Value::U64(s.ends_tick)),
            kv("remaining_ticks", Value::U64(s.remaining_ticks(tick))),
            kv("locked", Value::Bool(locked)),
            kv("preview_cleared_on_lock", Value::Bool(cleared)),
            kv("model_notification_exposure_allowed", Value::Bool(false)),
            kv("notice_disposition", disp),
            kv("bypass_reason", bp_v),
            kv("delivered_immediately", Value::Bool(imm)),
            kv("queued_count", Value::U64(r.queued_entries().len() as u64)),
            kv("immediate_bypass_count", Value::U64(bp)),
            kv("automatic_consent_granted", Value::Bool(false)),
            kv("private_previews", encode_str_list(&previews)),
        ])
    }

    pub(crate) fn exec_agent_focus_set(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mode = FocusMode::parse(require_str_arg(req, "mode")?)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_focus_mode"))?;
        if parse_bool_arg(req, "end_early", false)? {
            let rsn = optional_str_arg(req, "reason")?.unwrap_or("ended early");
            let r = &mut self.contracts.decision_focus.router;
            let _ = r.end_focus_early(tick, rsn, &BTreeMap::new());
            return Ok((
                None,
                self.focus_map(tick, Value::Null, Value::Null, false),
                String::from("focus:handoff"),
            ));
        }
        let (mut disp, mut bp, mut imm) = (Value::Null, Value::Null, false);
        if let Some(title) = optional_str_arg(req, "notice_title")? {
            let kind = optional_str_arg(req, "notice_kind")?.unwrap_or("routine");
            let prev = opt_s(req, "notice_preview")?.unwrap_or_default();
            let nid = self.contracts.decision_focus.alloc_notice_id();
            let dl = tick + DEFAULT_DEADLINE_TICKS;
            let mut it =
                AttentionItem::from_notice_kind(nid, String::from(title), prev, kind, tick, dl);
            it.project_id = opt_s(req, "project_id")?;
            it.dedup_key = opt_s(req, "dedup_key")?;
            it.sender_contact = opt_s(req, "sender_contact")?;
            it.alert_class = opt_s(req, "alert_class")?;
            match self.contracts.decision_focus.router.route_item(it, tick) {
                DeliveryDisposition::DeliveredImmediately { bypass } => {
                    imm = true;
                    disp = sv("delivered_immediately");
                    bp = bypass.map_or(Value::Null, |b| sv(b.as_str()));
                }
                DeliveryDisposition::QueuedForHandoff => disp = sv("queued_for_handoff"),
                DeliveryDisposition::Deduplicated => disp = sv("deduplicated"),
            }
        } else {
            let def = u64::from(mode.batches_routine()) * DEFAULT_FOCUS_DURATION_TICKS;
            let dur = parse_u64_arg(req, "duration_ticks")?.unwrap_or(def);
            let contacts = parse_string_list(req, "urgent_contacts")?;
            let classes = parse_string_list(req, "user_alert_classes")?;
            let opts = FocusStartOptions {
                wall_clock_start_secs: self.ntp_unix_secs,
                project_id: optional_str_arg(req, "project_id")?,
                extra_urgent_contacts: &contacts,
                extra_alert_classes: &classes,
            };
            let r = &mut self.contracts.decision_focus.router;
            r.start_focus(mode, tick, dur, opts).map_err(att_err)?;
        }
        let m = self.contracts.decision_focus.router.session().mode.as_str();
        Ok((
            None,
            self.focus_map(tick, disp, bp, imm),
            format!("focus:{m}"),
        ))
    }

    pub(crate) fn exec_agent_focus_summary(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let r = &mut self.contracts.decision_focus.router;
        if parse_bool_arg(req, "model_context", false)? {
            r.export_notifications_for_model().map_err(att_err)?;
        }
        if parse_bool_arg(req, "finalize_if_expired", true)? {
            let _ = r.tick_and_maybe_finish(tick, &BTreeMap::new());
        }
        let m = self.focus_map(tick, Value::Null, Value::Null, false);
        Ok((None, m, String::from("focus:summary")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext};
    use rustic_rbus::{
        AutonomyMode, CallResponse, ConfirmationPolicy, GrantIssuePayload, ResourceScope, SubjectId,
    };

    fn go(
        e: &mut BrokerEngine<MockFs>,
        adm: bool,
        act: &str,
        args: Vec<(String, Value)>,
        t: u64,
    ) -> CallResponse {
        let pid = if adm { 1 } else { 55 };
        let who = CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin: adm,
        };
        let req = CallRequest {
            service: String::from("agent"),
            action: String::from(act),
            resource: String::from("service:agent"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(who, &req, t)
    }

    #[test]
    fn broker_decision_self_approval_and_focus_bypass() {
        let mut e = BrokerEngine::new(MockFs::new());
        let adm = CallerContext {
            subject: SubjectId::new(BOOT_GEN, 1),
            is_admin: true,
        };
        let g = GrantIssuePayload {
            subject: SubjectId::new(BOOT_GEN, 55),
            scope: ResourceScope::service("agent").unwrap(),
            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: Some(50_000),
            snapshot_name: None,
        };
        e.handle_grant_issue(adm, g, 10).unwrap();
        let sa = |xs: &[(&str, &str)]| xs.iter().map(|&(k, v)| kv(k, sv(v))).collect::<Vec<_>>();
        let ch = "pin|Pin|Safe|false|true;up|Up|CVE|true|true;vend|Vend|Local|false|true";
        let sub_a = sa(&[("title", "Up"), ("summary", "3-way"), ("choices", ch)]);
        let sub = go(&mut e, false, "decision_submit", sub_a, 20);
        let rid = sub
            .payload
            .get("request_id")
            .and_then(Value::as_u64)
            .unwrap();
        assert_eq!(sub.status, Ok(()));
        assert_eq!(sub.payload.get("choice_count"), Some(&Value::U64(3)));

        let ra = |c| {
            let mut a = sa(&[("choice_id", c), ("observed_revision", "rev-1")]);
            a.push(kv("request_id", Value::U64(rid)));
            a.push(kv("hardware_confirmed", Value::Bool(true)));
            a
        };
        assert_eq!(
            go(&mut e, false, "decision_resolve", ra("up"), 25).status,
            Err(RBusError::Denied)
        );
        let lst = go(
            &mut e,
            true,
            "decision_list",
            vec![kv("request_id", Value::U64(rid))],
            26,
        );
        assert_eq!(lst.payload.get("count"), Some(&Value::U64(1)));
        let win = go(&mut e, true, "decision_resolve", ra("up"), 30);
        assert_eq!(win.status, Ok(()));
        assert_eq!(win.payload.get("executed_actions"), Some(&Value::U64(1)));
        assert_eq!(
            go(&mut e, true, "decision_resolve", ra("pin"), 31).status,
            Err(RBusError::Conflict)
        );

        let mut a = vec![
            kv("mode", sv("focus")),
            kv("duration_ticks", Value::U64(1000)),
        ];
        assert_eq!(go(&mut e, true, "focus_set", a, 40).status, Ok(()));
        let n = |e: &mut BrokerEngine<MockFs>, t, k, p, tk| {
            let xs = &[
                ("mode", "focus"),
                ("notice_title", t),
                ("notice_kind", k),
                ("notice_preview", p),
            ];
            go(e, true, "focus_set", sa(xs), tk)
        };
        let q = n(&mut e, "PR", "routine", "SECRET", 41);
        let c = n(&mut e, "SMART", "critical_warning", "", 42);
        let tp = n(&mut e, "TP", "trusted_prompt", "", 43);
        let chk = |r: &CallResponse, k, v| assert_eq!(r.payload.get(k), Some(&sv(v)));
        chk(&q, "notice_disposition", "queued_for_handoff");
        chk(&c, "bypass_reason", "critical_system_warning");
        chk(&tp, "bypass_reason", "trusted_system_prompt");
        a = vec![kv("model_context", Value::Bool(true))];
        assert_eq!(
            go(&mut e, true, "focus_summary", a, 44).status,
            Err(RBusError::Denied)
        );
        e.contracts.reset_on_lock();
        let sum = go(&mut e, true, "focus_summary", vec![], 45);
        let sp = &sum.payload;
        assert_eq!(sp.get("preview_cleared_on_lock"), Some(&Value::Bool(true)));
        assert_eq!(sp.get("private_previews"), Some(&Value::List(vec![])));
        assert_eq!(sp.get("immediate_bypass_count"), Some(&Value::U64(2)));
    }
}
