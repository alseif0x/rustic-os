// SPDX-License-Identifier: Apache-2.0
//! First-party `service:agent` RBus handlers for `#308` Proof Receipts and `#309` Pre-Mission
//! Agent Contracts, enforcing strict narrowing-only intersection against `/etc/agents/policy`
//! and live `ADR-0002` grants with strictly RAM-only runtime state (`ADR-0005`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    AgentContract, AgentKind, AgentPolicy, ContractAmendmentRequest, DispatchRequest,
    NewAgentContractParams, SubagentContractParams, authorize_dispatch, compute_plan_digest,
    derive_subagent_contract, parse_policy, render_contract_preview, render_contract_vs_receipts,
};
use rustic_rbus::{CallRequest, ConfirmationPolicy, RBusError, SubjectId, Value};

use crate::contract_schema::{
    effective_policy_narrowed_scopes, encode_contract, encode_str_list, kv, map_contract_err,
    parse_bool_arg, parse_concrete_action, parse_hex_digest32, parse_policy_scope_arg,
    parse_string_list, parse_u64_arg, sv,
};
use crate::engine::{
    BOOT_GEN, BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};

fn require_contract_id(req: &CallRequest) -> Result<u64, ExecFailure> {
    parse_u64_arg(req, "contract_id")?
        .filter(|&id| id > 0)
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_contract_id"))
}

fn policy_corrupt_err(code: &'static str, detail: String) -> ExecFailure {
    ExecFailure {
        error: RBusError::Denied,
        detail: "policy_corrupt",
        new_version: None,
        payload: Value::Map(vec![
            kv("error", sv("policy_corrupt")),
            kv("policy_code", sv(code)),
            kv("policy_error", Value::Str(detail)),
        ]),
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn resolve_effective_contract_policy(
        &mut self,
        req: &CallRequest,
    ) -> Result<(AgentPolicy, &'static str), ExecFailure> {
        if let Some(raw_policy) = optional_str_arg(req, "policy_text")? {
            let parsed = parse_policy(raw_policy)
                .map_err(|err| policy_corrupt_err(err.code(), err.describe()))?;
            return Ok((parsed, "override"));
        }
        match self.load_agent_policy() {
            Ok((policy, true)) => Ok((policy, "loaded")),
            Ok((policy, false)) => Ok((policy, "missing")),
            Err((code, detail)) => Err(policy_corrupt_err(code, detail)),
        }
    }

    pub(crate) fn exec_agent_contract_create(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let objective = require_str_arg(req, "objective")?;
        let actor = require_str_arg(req, "actor")?;
        let actor_kind = match optional_str_arg(req, "actor_kind")? {
            None => AgentKind::Custom,
            Some(raw) => AgentKind::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_agent_kind")
            })?,
        };
        let time_limit_ms = parse_u64_arg(req, "time_limit_ms")?
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_time_limit_ms"))?;
        let spend_ceiling_minor = parse_u64_arg(req, "spend_ceiling_minor")?.ok_or_else(|| {
            ExecFailure::with_detail(RBusError::Invalid, "missing_spend_ceiling_minor")
        })?;
        let readable_scopes = parse_string_list(req, "readable_scopes")?;
        let writable_scopes = parse_string_list(req, "writable_scopes")?;
        let allowed_hosts = parse_string_list(req, "allowed_hosts")?;
        let allowed_effects = parse_string_list(req, "allowed_effects")?;

        let contract = if let Some(parent_id) = parse_u64_arg(req, "parent_contract_id")? {
            let parent = self.contracts.get(parent_id).cloned().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "contract_not_found")
            })?;
            let child_id = self.contracts.alloc_contract_id();
            derive_subagent_contract(
                &parent,
                SubagentContractParams {
                    child_contract_id: child_id,
                    child_actor: String::from(actor),
                    child_actor_kind: actor_kind,
                    child_objective: String::from(objective),
                    requested_time_limit_ms: time_limit_ms,
                    requested_spend_ceiling_minor: spend_ceiling_minor,
                    requested_readable_scopes: readable_scopes,
                    requested_writable_scopes: writable_scopes,
                    requested_hosts: allowed_hosts,
                    requested_effects: allowed_effects,
                    now_tick: tick,
                },
            )
            .map_err(map_contract_err)?
        } else {
            let target_revision = require_str_arg(req, "target_revision")?;
            let steps = parse_string_list(req, "steps")?;
            let plan_digest = match optional_str_arg(req, "plan_digest")? {
                Some(hex) => parse_hex_digest32(hex)?,
                None => {
                    let refs: Vec<&str> = steps.iter().map(String::as_str).collect();
                    compute_plan_digest(objective, target_revision, &refs)
                }
            };
            let id = self.contracts.alloc_contract_id();
            let mut draft = AgentContract::new_draft(NewAgentContractParams {
                contract_id: id,
                plan_digest,
                target_revision: String::from(target_revision),
                objective: String::from(objective),
                actor: String::from(actor),
                actor_kind,
                time_limit_ms,
                currency: String::from(optional_str_arg(req, "currency")?.unwrap_or("EUR")),
                spend_ceiling_minor,
                readable_scopes,
                writable_scopes,
                allowed_hosts,
                allowed_effects,
                exclusions: parse_string_list(req, "exclusions")?,
                success_checks: parse_string_list(req, "success_checks")?,
                recovery_limits: parse_string_list(req, "recovery_limits")?,
                irreversible_actions: parse_string_list(req, "irreversible_actions")?,
                affected_recipients: parse_string_list(req, "affected_recipients")?,
                unresolved_requirements: parse_string_list(req, "unresolved_requirements")?,
            })
            .map_err(map_contract_err)?;
            for step in &steps {
                draft.add_pending_step(step);
            }
            draft
        };

        let cid = contract.contract_id;
        let payload = Value::Map(vec![
            kv("contract_id", Value::U64(cid)),
            kv("contract", encode_contract(&contract)),
            kv("preview", Value::Str(render_contract_preview(&contract))),
        ]);
        self.contracts.insert_contract(contract);
        Ok((None, payload, format!("contract:{cid}")))
    }

    pub(crate) fn exec_agent_contract_approve(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let cid = require_contract_id(req)?;
        let resolve = parse_bool_arg(req, "resolve_requirements", false)?;
        let c = self
            .contracts
            .get_mut(cid)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "contract_not_found"))?;
        if resolve {
            c.unresolved_requirements.clear();
        }
        c.approve(tick).map_err(map_contract_err)?;
        let payload = Value::Map(vec![
            kv("contract_id", Value::U64(cid)),
            kv("status", sv(c.status.as_str())),
            kv("contract", encode_contract(c)),
            kv("preview", Value::Str(render_contract_preview(c))),
        ]);
        Ok((None, payload, format!("contract:{cid}")))
    }

    pub(crate) fn exec_agent_contract_preview(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cid = require_contract_id(req)?;
        let include_receipts = parse_bool_arg(req, "include_receipts", false)?;
        let (policy, policy_status) = self.resolve_effective_contract_policy(req)?;
        let c =
            self.contracts.get(cid).cloned().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "contract_not_found")
            })?;
        let narrowed = effective_policy_narrowed_scopes(&c, &policy);
        let matched = policy.matching_rules(&c.actor, c.actor_kind).len() as u64;
        let cmp = if include_receipts {
            Value::Str(render_contract_vs_receipts(
                &c,
                self.contracts.ledger.receipts(),
                self.contracts.ledger.skipped_steps(),
            ))
        } else {
            Value::Null
        };
        let payload = Value::Map(vec![
            kv("contract_id", Value::U64(cid)),
            kv("contract", encode_contract(&c)),
            kv("preview", Value::Str(render_contract_preview(&c))),
            kv("policy_status", sv(policy_status)),
            kv("policy_matching_rules", Value::U64(matched)),
            kv("effective_narrowed_scopes", encode_str_list(&narrowed)),
            kv("contract_vs_receipts", cmp),
        ]);
        Ok((None, payload, format!("contract:{cid}")))
    }

    pub(crate) fn exec_agent_contract_check(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cid = require_contract_id(req)?;
        let action = parse_concrete_action(require_str_arg(req, "action")?)?;
        let scope = parse_policy_scope_arg(require_str_arg(req, "scope")?)?;
        let effect = require_str_arg(req, "effect")?;
        let current_rev = require_str_arg(req, "current_target_revision")?;
        let host = optional_str_arg(req, "host")?;
        let cost_minor = parse_u64_arg(req, "estimated_cost_minor")?.unwrap_or(0);
        let target_pid = parse_u64_arg(req, "subject_pid")?.unwrap_or(caller.subject.pid);
        if target_pid == 0 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_subject_pid",
            ));
        }
        if !caller.is_admin && target_pid != caller.subject.pid {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required_for_other_pid",
            ));
        }
        let (policy, policy_status) = self.resolve_effective_contract_policy(req)?;
        let c =
            self.contracts.get(cid).cloned().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "contract_not_found")
            })?;
        let actor = optional_str_arg(req, "actor")?.unwrap_or(c.actor.as_str());
        let actor_kind = match optional_str_arg(req, "actor_kind")? {
            None => c.actor_kind,
            Some(raw) => AgentKind::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_agent_kind")
            })?,
        };
        let plan_digest = match optional_str_arg(req, "current_plan_digest")? {
            Some(hex) => parse_hex_digest32(hex)?,
            None => c.plan_digest,
        };
        let dreq = DispatchRequest {
            actor,
            actor_kind,
            subject: SubjectId::new(BOOT_GEN, target_pid),
            action,
            scope: &scope,
            host,
            effect,
            current_target_revision: current_rev,
            current_plan_digest: plan_digest,
            estimated_cost_minor: cost_minor,
            now_tick: tick,
        };
        let (allowed, code, conf, gid, rem_t, rem_b) =
            match authorize_dispatch(&c, &policy, self.authority.list_grants(), &dreq) {
                Ok(auth) => (
                    true,
                    "ok",
                    match auth.confirmation {
                        ConfirmationPolicy::None => "none",
                        ConfirmationPolicy::Required => "required",
                    },
                    Value::U64(auth.matched_grant_id.raw()),
                    auth.remaining_time_ms,
                    auth.remaining_budget_minor,
                ),
                Err(err) => (
                    false,
                    err.code(),
                    "required",
                    Value::Null,
                    c.remaining_time_ms(tick),
                    c.remaining_budget_minor(),
                ),
            };
        let payload = Value::Map(vec![
            kv("contract_id", Value::U64(cid)),
            kv("contract_version", Value::U64(u64::from(c.version))),
            kv("allowed", Value::Bool(allowed)),
            kv("code", sv(code)),
            kv("confirmation", sv(conf)),
            kv("matched_grant_id", gid),
            kv("remaining_time_ms", Value::U64(rem_t)),
            kv("remaining_budget_minor", Value::U64(rem_b)),
            kv("policy_status", sv(policy_status)),
        ]);
        Ok((None, payload, format!("contract:{cid}")))
    }

    pub(crate) fn exec_agent_contract_amend(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let cid = require_contract_id(req)?;
        let amend_req = ContractAmendmentRequest {
            reviewer: String::from(require_str_arg(req, "reviewer")?),
            reason: String::from(require_str_arg(req, "reason")?),
            add_hosts: parse_string_list(req, "add_hosts")?,
            add_readable_scopes: parse_string_list(req, "add_readable_scopes")?,
            add_writable_scopes: parse_string_list(req, "add_writable_scopes")?,
            add_effects: parse_string_list(req, "add_effects")?,
            new_spend_ceiling_minor: parse_u64_arg(req, "new_spend_ceiling_minor")?,
            new_time_limit_ms: parse_u64_arg(req, "new_time_limit_ms")?,
            new_target_revision: optional_str_arg(req, "new_target_revision")?.map(String::from),
            new_plan_digest: match optional_str_arg(req, "new_plan_digest")? {
                Some(hex) => Some(parse_hex_digest32(hex)?),
                None => None,
            },
        };
        let c = self
            .contracts
            .get_mut(cid)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "contract_not_found"))?;
        c.apply_amendment(amend_req, tick)
            .map_err(map_contract_err)?;
        let payload = Value::Map(vec![
            kv("contract_id", Value::U64(cid)),
            kv("version", Value::U64(u64::from(c.version))),
            kv("amendment_count", Value::U64(c.amendments.len() as u64)),
            kv("contract", encode_contract(c)),
            kv("preview", Value::Str(render_contract_preview(c))),
        ]);
        Ok((None, payload, format!("contract:{cid}")))
    }

    pub(crate) fn exec_agent_contract_cancel(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cid = require_contract_id(req)?;
        let reason = optional_str_arg(req, "reason")?.unwrap_or("operator_cancelled");
        let c = self
            .contracts
            .get_mut(cid)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "contract_not_found"))?;
        let report = c.cancel_midway(reason, tick).map_err(map_contract_err)?;
        let payload = Value::Map(vec![
            kv("contract_id", Value::U64(cid)),
            kv("status", sv(c.status.as_str())),
            kv(
                "cancelled_pending_steps",
                encode_str_list(&report.cancelled_pending_steps),
            ),
            kv(
                "preserved_completed_effects_count",
                Value::U64(report.preserved_completed_effects.len() as u64),
            ),
            kv("contract", encode_contract(c)),
            kv("preview", Value::Str(render_contract_preview(c))),
        ]);
        Ok((None, payload, format!("contract:{cid}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_agent::AGENT_POLICY_PATH;
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallResponse, GrantIssuePayload, ResourceScope, SubjectId,
    };

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 1),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 42),
        is_admin: false,
    };

    fn call(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        svc: &str,
        act: &str,
        args: &[(&str, Value)],
        tick: u64,
    ) -> CallResponse {
        eng.handle_call(
            who,
            &CallRequest {
                service: String::from(svc),
                action: String::from(act),
                resource: format!("service:{svc}"),
                args: args.iter().map(|(k, v)| kv(k, v.clone())).collect(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            tick,
        )
    }

    fn ag(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        act: &str,
        args: &[(&str, Value)],
        tick: u64,
    ) -> CallResponse {
        call(eng, who, "agent", act, args, tick)
    }

    fn engine_with_policy() -> BrokerEngine<MockFs> {
        let mut fs = MockFs::new();
        fs.seed_file(
            AGENT_POLICY_PATH,
            b"format = rustic-agent-policy-v1\n\
[rule coder-work]\nagent = coder\nkind = external_mcp\nscope = /work/repo\nactions = read, write\nconfirmation = none\nmax_ttl_ms = 3600000\n\
[rule coder-mission]\nagent = coder\nkind = external_mcp\nscope = service:mission\nactions = read, snapshot\nconfirmation = none\nmax_ttl_ms = 3600000\n",
        );
        let mut eng = BrokerEngine::new(fs);
        for (scope, actions) in [
            (
                ResourceScope::service("agent").unwrap(),
                ActionMask::CREATE | ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::workspace("/work/repo").unwrap(),
                ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::service("mission").unwrap(),
                ActionMask::READ | ActionMask::SNAPSHOT,
            ),
        ] {
            eng.handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope,
                    actions,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(500_000),
                    snapshot_name: None,
                },
                1,
            )
            .unwrap();
        }
        eng
    }

    #[test]
    fn broker_contract_45min_eur150_branch_only_narrowing_subagent_amend_and_cancel() {
        let mut eng = engine_with_policy();
        let created = ag(
            &mut eng,
            AGENT,
            "contract_create",
            &[
                ("objective", sv("fix parser on branch")),
                ("actor", sv("coder")),
                ("actor_kind", sv("external_mcp")),
                ("target_revision", sv("rev-100")),
                ("steps", sv("step-edit,step-test")),
                ("time_limit_ms", Value::U64(45 * 60 * 1000)),
                ("currency", sv("EUR")),
                ("spend_ceiling_minor", Value::U64(150)),
                ("readable_scopes", sv("/work/repo")),
                ("writable_scopes", sv("/missions/7")),
                ("allowed_hosts", sv("ci.example.test")),
                ("allowed_effects", sv("branch_write,run_tests")),
                ("exclusions", sv("/prod,prod.example.test")),
                ("success_checks", sv("cargo test passes")),
                ("irreversible_actions", sv("external_release")),
                ("affected_recipients", sv("maintainers@example.test")),
                ("unresolved_requirements", sv("confirm branch 7")),
            ],
            100,
        );
        assert_eq!(created.status, Ok(()));
        let cid = created
            .payload
            .get("contract_id")
            .and_then(Value::as_u64)
            .unwrap();

        let prev = ag(
            &mut eng,
            AGENT,
            "contract_preview",
            &[("contract_id", Value::U64(cid))],
            101,
        );
        let prev_txt = prev.payload.get("preview").and_then(Value::as_str).unwrap();
        assert!(
            prev_txt.contains("45m")
                && prev_txt.contains("EUR 1.50")
                && prev_txt.contains("UNRESOLVED REQUIREMENTS")
        );
        assert_eq!(
            prev.payload.get("policy_status").and_then(Value::as_str),
            Some("loaded")
        );

        assert_eq!(
            ag(
                &mut eng,
                AGENT,
                "contract_approve",
                &[("contract_id", Value::U64(cid))],
                102
            )
            .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            ag(
                &mut eng,
                ADMIN,
                "contract_approve",
                &[("contract_id", Value::U64(cid))],
                103
            )
            .status,
            Err(RBusError::Invalid)
        );
        assert_eq!(
            ag(
                &mut eng,
                ADMIN,
                "contract_approve",
                &[
                    ("contract_id", Value::U64(cid)),
                    ("resolve_requirements", Value::Bool(true))
                ],
                104
            )
            .status,
            Ok(())
        );

        let chk = |eng: &mut BrokerEngine<MockFs>,
                   action: &str,
                   scope: &str,
                   host: Option<&str>,
                   rev: &str,
                   cost: u64,
                   tick: u64| {
            let mut a = vec![
                ("contract_id", Value::U64(cid)),
                ("action", sv(action)),
                ("scope", sv(scope)),
                ("effect", sv("branch_write")),
                ("current_target_revision", sv(rev)),
                ("estimated_cost_minor", Value::U64(cost)),
            ];
            if let Some(h) = host {
                a.push(("host", sv(h)));
            }
            ag(eng, AGENT, "contract_check", &a, tick)
        };
        assert_eq!(
            chk(
                &mut eng,
                "write",
                "/missions/7/p.rs",
                Some("ci.example.test"),
                "rev-100",
                75,
                110
            )
            .payload
            .get("allowed")
            .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            chk(
                &mut eng,
                "write",
                "/work/repo/p.rs",
                None,
                "rev-100",
                10,
                111
            )
            .payload
            .get("code")
            .and_then(Value::as_str),
            Some("contract_scope_denied")
        );
        assert_eq!(
            chk(
                &mut eng,
                "write",
                "/prod/db.cfg",
                Some("prod.example.test"),
                "rev-100",
                10,
                112
            )
            .payload
            .get("code")
            .and_then(Value::as_str),
            Some("excluded_by_contract")
        );
        assert_eq!(
            chk(
                &mut eng,
                "write",
                "/missions/7/p.rs",
                None,
                "rev-101",
                10,
                113
            )
            .payload
            .get("code")
            .and_then(Value::as_str),
            Some("stale_target_revision")
        );
        assert_eq!(
            chk(
                &mut eng,
                "write",
                "/missions/7/p.rs",
                None,
                "rev-100",
                200,
                114
            )
            .payload
            .get("code")
            .and_then(Value::as_str),
            Some("contract_budget_exceeded")
        );
        // Contract never widens policy: policy_text empty denies immediately.
        let pol_deny = ag(
            &mut eng,
            AGENT,
            "contract_check",
            &[
                ("contract_id", Value::U64(cid)),
                ("action", sv("write")),
                ("scope", sv("/missions/7/p.rs")),
                ("effect", sv("branch_write")),
                ("current_target_revision", sv("rev-100")),
                ("policy_text", sv("format = rustic-agent-policy-v1\n")),
            ],
            115,
        );
        assert_eq!(
            pol_deny.payload.get("code").and_then(Value::as_str),
            Some("policy_denied")
        );

        // Subagent contract rejects over-budget or unapproved host; succeeds within remaining limits.
        let sub_bad = ag(
            &mut eng,
            AGENT,
            "contract_create",
            &[
                ("parent_contract_id", Value::U64(cid)),
                ("objective", sv("sub-test")),
                ("actor", sv("sub")),
                ("time_limit_ms", Value::U64(60_000)),
                ("spend_ceiling_minor", Value::U64(999)),
                ("readable_scopes", sv("/work/repo")),
                ("allowed_hosts", sv("ci.example.test")),
                ("allowed_effects", sv("run_tests")),
            ],
            118,
        );
        assert_eq!(sub_bad.status, Err(RBusError::Invalid));

        // Reviewed admin amendment raises ceiling and adds host.
        let amended = ag(
            &mut eng,
            ADMIN,
            "contract_amend",
            &[
                ("contract_id", Value::U64(cid)),
                ("reviewer", sv("alice")),
                ("reason", sv("add staging host")),
                ("add_hosts", sv("staging.example.test")),
                ("new_spend_ceiling_minor", Value::U64(250)),
            ],
            120,
        );
        assert_eq!(
            amended.payload.get("version").and_then(Value::as_u64),
            Some(2)
        );

        // Record verified file effect, then cancel midway and confirm preservation + block.
        let rec = ag(
            &mut eng,
            AGENT,
            "receipt_record",
            &[
                ("contract_id", Value::U64(cid)),
                ("operation_id", sv("op-edit-1")),
                ("step_id", sv("step-edit")),
                ("actor", sv("coder")),
                ("authorized_target", sv("/missions/7/p.rs")),
                ("input_revision", sv("rev-100")),
                ("expected_effect", sv("branch_write")),
                ("verifier", sv("file_change")),
                ("expected_revision", sv("rev-100b")),
                ("observed_revision", sv("rev-100b")),
                ("request_accepted", Value::Bool(true)),
                ("cost_minor", Value::U64(50)),
            ],
            130,
        );
        assert_eq!(
            rec.payload.get("state").and_then(Value::as_str),
            Some("verified")
        );

        let cancel = ag(
            &mut eng,
            AGENT,
            "contract_cancel",
            &[("contract_id", Value::U64(cid)), ("reason", sv("halt"))],
            140,
        );
        assert_eq!(
            cancel
                .payload
                .get("preserved_completed_effects_count")
                .and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            chk(
                &mut eng,
                "write",
                "/missions/7/p.rs",
                None,
                "rev-100",
                5,
                145
            )
            .payload
            .get("code")
            .and_then(Value::as_str),
            Some("contract_cancelled")
        );
    }

    #[test]
    fn broker_deploy_reconcile_unknown_stale_compensation_redacted_export_and_lock_reset() {
        let mut eng = engine_with_policy();

        // 1) Dropped response with status endpoint reconciles without duplicate deploy.
        let d1 = ag(
            &mut eng,
            AGENT,
            "receipt_record",
            &[
                ("operation_id", sv("deploy-42")),
                ("authorized_target", sv("staging-deploy")),
                ("input_revision", sv("rev-7")),
                ("expected_effect", sv("deploy staging")),
                ("verifier", sv("mock_deploy")),
                ("deploy_service", sv("staging-deploy")),
                ("has_status_endpoint", Value::Bool(true)),
                ("target_revision", sv("rev-8")),
                (
                    "model_statement",
                    sv(
                        "used sk-secret999 ghp_tok888 Bearer jwt777 token=t1 password=p1 /vault/key.pem",
                    ),
                ),
            ],
            200,
        );
        assert_eq!(
            d1.payload.get("state").and_then(Value::as_str),
            Some("executed_unverified")
        );
        assert_eq!(
            d1.payload.get("dispatch_count").and_then(Value::as_u64),
            Some(1)
        );
        let r1_id = d1
            .payload
            .get("receipt_id")
            .and_then(Value::as_u64)
            .unwrap();

        let rec1 = ag(
            &mut eng,
            AGENT,
            "receipt_reconcile",
            &[
                ("operation_id", sv("deploy-42")),
                ("deploy_service", sv("staging-deploy")),
            ],
            210,
        );
        assert_eq!(
            rec1.payload.get("state").and_then(Value::as_str),
            Some("verified")
        );
        assert_eq!(
            rec1.payload.get("dispatch_count").and_then(Value::as_u64),
            Some(1)
        );

        // 2) Revision change marks verified receipt stale; compensation preserves original_outcome.
        let stale = ag(
            &mut eng,
            AGENT,
            "receipt_record",
            &[
                ("authorized_target", sv("staging-deploy")),
                ("invalidate_target_revision", sv("rev-9")),
            ],
            215,
        );
        assert_eq!(
            stale
                .payload
                .get("marked_stale_count")
                .and_then(Value::as_u64),
            Some(1)
        );
        let comp = ag(
            &mut eng,
            AGENT,
            "receipt_record",
            &[
                ("compensate_receipt_id", Value::U64(r1_id)),
                ("operation_id", sv("comp-42")),
                ("detail", sv("rolled back")),
            ],
            218,
        );
        assert_eq!(
            comp.payload
                .get("original_receipt")
                .and_then(|v| v.get("original_outcome"))
                .and_then(Value::as_str),
            Some("verified")
        );
        assert_eq!(
            comp.payload
                .get("original_receipt")
                .and_then(|v| v.get("state"))
                .and_then(Value::as_str),
            Some("reverted")
        );

        // 3) Ambiguous dropped response with NO status endpoint -> Unknown + retry gate.
        let d2 = ag(
            &mut eng,
            AGENT,
            "receipt_record",
            &[
                ("operation_id", sv("deploy-99")),
                ("authorized_target", sv("legacy-hook")),
                ("input_revision", sv("rev-7")),
                ("expected_effect", sv("deploy legacy")),
                ("verifier", sv("mock_deploy")),
                ("deploy_service", sv("legacy-hook")),
                ("has_status_endpoint", Value::Bool(false)),
                ("target_revision", sv("rev-8")),
            ],
            220,
        );
        assert_eq!(
            d2.payload.get("state").and_then(Value::as_str),
            Some("unknown")
        );
        assert_eq!(
            ag(
                &mut eng,
                AGENT,
                "receipt_reconcile",
                &[
                    ("operation_id", sv("deploy-99")),
                    ("prepare_retry", Value::Bool(true)),
                    ("human_confirmed_retry", Value::Bool(false))
                ],
                225
            )
            .status,
            Err(RBusError::Denied)
        );
        assert_eq!(
            ag(
                &mut eng,
                AGENT,
                "receipt_reconcile",
                &[
                    ("operation_id", sv("deploy-99")),
                    ("prepare_retry", Value::Bool(true)),
                    ("human_confirmed_retry", Value::Bool(true))
                ],
                226
            )
            .status,
            Ok(())
        );
        assert_eq!(
            ag(
                &mut eng,
                AGENT,
                "receipt_record",
                &[
                    ("skipped", Value::Bool(true)),
                    ("step_id", sv("step-skip")),
                    ("detail", sv("skipped /vault/x"))
                ],
                228
            )
            .status,
            Ok(())
        );

        // 4) Redacted export strips all secrets; session lock resets RAM-only state cleanly.
        let exp = ag(&mut eng, AGENT, "receipt_export", &[], 230);
        let export_txt = exp.payload.get("export").and_then(Value::as_str).unwrap();
        let summary_txt = exp.payload.get("summary").and_then(Value::as_str).unwrap();
        for text in [export_txt, summary_txt] {
            for secret in [
                "sk-secret999",
                "ghp_tok888",
                "jwt777",
                "t1",
                "p1",
                "/vault/key.pem",
                "/vault/x",
            ] {
                assert!(!text.contains(secret), "leaked {secret}:\n{text}");
            }
        }
        assert_eq!(
            call(&mut eng, ADMIN, "session", "lock", &[], 240).status,
            Ok(())
        );
        assert_eq!(
            ag(&mut eng, AGENT, "receipt_export", &[], 245)
                .payload
                .get("receipt_count")
                .and_then(Value::as_u64),
            Some(0)
        );
    }
}
