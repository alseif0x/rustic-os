// SPDX-License-Identifier: Apache-2.0
//! First-party `service:agent` RBus handlers and schema descriptors for `#311`
//! Autonomy Profiles / Policy Presets (`ADR-0002` concrete rules, default-deny
//! layered evaluation, non-auto-expanding recommendations, and immediate revocation).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::autonomy_presets::{
    AutonomyState, DecisionContext, DecisionSource, DecisionVerdict, EffectKind, OperationRequest,
    OperationTarget, PolicyLayerEntry, PresetError, TargetKind, is_branch_target, preview_preset,
    resolve_effective_decision, serialize_autonomy_state,
};
use rustic_agent::{AgentKind, PolicyRule, parse_policy};
use rustic_rbus::{
    ActionDesc, ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, ParamDesc, ParamType,
    RBusError, Value,
};

use crate::contract_schema::{encode_str_list, kv, parse_concrete_action, sv};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

fn map_preset_err(err: PresetError) -> ExecFailure {
    let rb = match err {
        PresetError::PresetNotFound => RBusError::NotFound,
        PresetError::CoarseTierForbidden
        | PresetError::VaultScopeForbidden
        | PresetError::OriginalDeletionForbidden
        | PresetError::ConfirmationBypassForbidden
        | PresetError::PresetExpired => RBusError::Denied,
        _ => RBusError::Invalid,
    };
    ExecFailure {
        error: rb,
        detail: err.code(),
        new_version: None,
        payload: Value::Map(vec![
            kv("error", sv(err.code())),
            kv("message", Value::Str(format!("{err:?}"))),
        ]),
    }
}

fn mode_str(mode: AutonomyMode) -> &'static str {
    match mode {
        AutonomyMode::Manual => "manual",
        AutonomyMode::Delegated => "delegated",
    }
}

/// Returns the 7 `service:agent` RBus action descriptors for `#311` Autonomy Profiles.
pub(crate) fn autonomy_preset_action_descs() -> Vec<ActionDesc> {
    vec![
        ActionDesc {
            name: String::from("preset_list"),
            description: String::from(
                "List editable ADR-0002 autonomy presets, active mode, and persisted recommendation declines",
            ),
            required_action: ActionMask::READ,
            params: Vec::new(),
        },
        ActionDesc {
            name: String::from("preset_preview"),
            description: String::from(
                "Compile an autonomy preset strictly to ADR-0002 PolicyRules and return plain-language + diff preview",
            ),
            required_action: ActionMask::READ,
            params: vec![p(
                "preset_id",
                ParamType::Str,
                true,
                "Stored autonomy preset identifier",
            )],
        },
        ActionDesc {
            name: String::from("preset_activate"),
            description: String::from(
                "Activate a validated preset or switch execution mode (manual mode cancels queued jobs immediately)",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                p(
                    "preset_id",
                    ParamType::Str,
                    false,
                    "Stored autonomy preset identifier to activate",
                ),
                p(
                    "mode",
                    ParamType::Str,
                    false,
                    "Target autonomy mode: 'manual' or 'delegated'",
                ),
            ],
        },
        ActionDesc {
            name: String::from("preset_evaluate"),
            description: String::from(
                "Evaluate effective decision and source across active preset, mode, branch-vs-original, and policy (default-deny)",
            ),
            required_action: ActionMask::READ,
            params: vec![
                p("actor", ParamType::Str, true, "Agent actor identifier"),
                p(
                    "actor_kind",
                    ParamType::Str,
                    false,
                    "Agent kind: external_mcp, internal_assistant, or custom",
                ),
                p(
                    "path",
                    ParamType::Str,
                    false,
                    "Canonical workspace or branch file path",
                ),
                p("service", ParamType::Str, false, "Named RBus service"),
                p(
                    "action",
                    ParamType::Str,
                    true,
                    "Concrete action: read, write, create, delete, exec, rollback, admin",
                ),
                p(
                    "effect_kind",
                    ParamType::Str,
                    false,
                    "Effect: download_sort, branch_code_edit, draft_create, external_send, original_delete, custom",
                ),
                p(
                    "destination",
                    ParamType::Str,
                    false,
                    "Optional outbound destination host or recipient",
                ),
                p(
                    "policy_text",
                    ParamType::Str,
                    false,
                    "Optional rustic-agent-policy-v1 text overriding /etc/agents/policy for dry-run",
                ),
            ],
        },
        ActionDesc {
            name: String::from("preset_decline"),
            description: String::from(
                "Record a human decline for a scoped recommendation with zero privilege expansion",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![
                p(
                    "recommendation_id",
                    ParamType::Str,
                    true,
                    "Recommendation identifier to decline",
                ),
                p(
                    "reason",
                    ParamType::Str,
                    false,
                    "Optional human decline note",
                ),
            ],
        },
        ActionDesc {
            name: String::from("preset_revoke"),
            description: String::from(
                "Immediately revoke active autonomy preset, return to manual mode, and cancel all queued jobs",
            ),
            required_action: ActionMask::ADMIN,
            params: vec![p("reason", ParamType::Str, false, "Revocation reason")],
        },
        ActionDesc {
            name: String::from("preset_reset"),
            description: String::from(
                "Reset autonomy presets to built-in starter defaults in safe manual mode while keeping declines",
            ),
            required_action: ActionMask::ADMIN,
            params: Vec::new(),
        },
    ]
}

fn policy_rules_to_global_entries(rules: &[PolicyRule]) -> Vec<PolicyLayerEntry> {
    rules
        .iter()
        .map(|r| PolicyLayerEntry {
            layer: DecisionSource::GlobalPolicy,
            rule_id: r.label.clone(),
            actor: r.agent_name.clone(),
            actor_kind: r.kind,
            scope: r.scope.clone(),
            target_kind: match r.scope {
                rustic_agent::PolicyScope::Workspace(_) => TargetKind::WorkspacePath,
                rustic_agent::PolicyScope::Service(_) => TargetKind::Service,
            },
            actions: r.actions,
            destination: None,
            verdict: match r.confirmation {
                ConfirmationPolicy::None => DecisionVerdict::AllowAuto,
                ConfirmationPolicy::Required => DecisionVerdict::RequireExactApproval,
            },
            expires_tick: None,
            reason: format!("global policy rule '{}'", r.label),
        })
        .collect()
}

fn encode_autonomy_summary(state: &AutonomyState) -> Value {
    let presets: Vec<Value> = state
        .presets
        .iter()
        .map(|pr| {
            Value::Map(vec![
                kv("preset_id", sv(&pr.preset_id)),
                kv("title", sv(&pr.title)),
                kv("schema_version", sv(&pr.schema_version)),
                kv("revision", Value::U64(pr.revision)),
                kv("rule_count", Value::U64(pr.rules.len() as u64)),
                kv("expires_tick", Value::U64(pr.expires_tick)),
            ])
        })
        .collect();
    let declined: Vec<String> = state
        .declined_recommendations
        .iter()
        .map(|d| d.recommendation_id.clone())
        .collect();
    Value::Map(vec![
        kv("mode", sv(mode_str(state.mode))),
        kv(
            "active_preset_id",
            state
                .active_preset_id
                .as_ref()
                .map_or(Value::Null, |id| sv(id)),
        ),
        kv("preset_count", Value::U64(state.presets.len() as u64)),
        kv("presets", Value::List(presets)),
        kv("declined_recommendations", encode_str_list(&declined)),
        kv(
            "pending_queued_jobs",
            Value::U64(state.queue.pending_count() as u64),
        ),
    ])
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_agent_preset_list(
        &mut self,
        _caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        Ok((
            None,
            encode_autonomy_summary(&self.contracts.autonomy),
            String::from("preset_list"),
        ))
    }

    pub(crate) fn exec_agent_preset_preview(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let preset_id = require_str_arg(req, "preset_id")?;
        let candidate = self
            .contracts
            .autonomy
            .presets
            .iter()
            .find(|p| p.preset_id == preset_id)
            .ok_or_else(|| map_preset_err(PresetError::PresetNotFound))?;
        let current = self.contracts.autonomy.active_preset();
        let preview = preview_preset(current, candidate).map_err(map_preset_err)?;
        let diffs: Vec<Value> = preview
            .rule_diffs
            .iter()
            .map(|d| {
                Value::Map(vec![
                    kv("rule_id", sv(&d.rule_id)),
                    kv("summary", sv(&d.summary)),
                ])
            })
            .collect();
        Ok((
            None,
            Value::Map(vec![
                kv("preset_id", sv(&preview.preset_id)),
                kv("schema_version", sv(&preview.schema_version)),
                kv("revision", Value::U64(preview.revision)),
                kv(
                    "plain_language_lines",
                    encode_str_list(&preview.plain_language_lines),
                ),
                kv(
                    "sensitive_guards",
                    encode_str_list(&preview.sensitive_guards),
                ),
                kv("rule_diffs", Value::List(diffs)),
                kv(
                    "compiled_policy_text",
                    Value::Str(preview.compiled_policy_text),
                ),
            ]),
            String::from("preset_preview"),
        ))
    }

    pub(crate) fn exec_agent_preset_activate(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(preset_id) = optional_str_arg(req, "preset_id")? {
            self.contracts
                .autonomy
                .activate_preset(preset_id, tick)
                .map_err(map_preset_err)?;
        }
        let mut cancelled_jobs = Vec::new();
        if let Some(raw_mode) = optional_str_arg(req, "mode")? {
            match raw_mode.trim() {
                "manual" => {
                    cancelled_jobs = self.contracts.autonomy.switch_to_manual_mode();
                }
                "delegated" => {
                    self.contracts
                        .autonomy
                        .enable_delegated_mode(tick)
                        .map_err(map_preset_err)?;
                }
                _ => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_autonomy_mode",
                    ));
                }
            }
        }
        let cancelled: Vec<Value> = cancelled_jobs.into_iter().map(Value::U64).collect();
        Ok((
            None,
            Value::Map(vec![
                kv("mode", sv(mode_str(self.contracts.autonomy.mode))),
                kv(
                    "active_preset_id",
                    self.contracts
                        .autonomy
                        .active_preset_id
                        .as_ref()
                        .map_or(Value::Null, |id| sv(id)),
                ),
                kv("cancelled_job_ids", Value::List(cancelled)),
            ]),
            String::from("preset_activate"),
        ))
    }

    pub(crate) fn exec_agent_preset_evaluate(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let actor = require_str_arg(req, "actor")?;
        let actor_kind = match optional_str_arg(req, "actor_kind")? {
            None => AgentKind::InternalAssistant,
            Some(raw) => AgentKind::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_agent_kind")
            })?,
        };
        let action_raw = require_str_arg(req, "action")?;
        let action = parse_concrete_action(action_raw)?;
        let effect_kind = match optional_str_arg(req, "effect_kind")? {
            None => EffectKind::Custom,
            Some(raw) => EffectKind::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_effect_kind")
            })?,
        };
        let destination = optional_str_arg(req, "destination")?.map(String::from);
        let (target, branch_target) = match (
            optional_str_arg(req, "path")?,
            optional_str_arg(req, "service")?,
        ) {
            (Some(path), None) => (
                OperationTarget::Path(String::from(path)),
                is_branch_target(path),
            ),
            (None, Some(svc)) => (OperationTarget::Service(String::from(svc)), false),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "specify_path_or_service",
                ));
            }
        };

        let global_entries = if let Some(raw_policy) = optional_str_arg(req, "policy_text")? {
            let parsed = parse_policy(raw_policy)
                .map_err(|err| ExecFailure::with_detail(RBusError::Denied, err.code()))?;
            policy_rules_to_global_entries(&parsed.rules)
        } else {
            match self.load_agent_policy() {
                Ok((policy, true)) => policy_rules_to_global_entries(&policy.rules),
                Ok((_, false)) => Vec::new(),
                Err((code, _)) => return Err(ExecFailure::with_detail(RBusError::Denied, code)),
            }
        };

        let op = OperationRequest {
            actor: String::from(actor),
            actor_kind,
            target,
            action,
            destination,
            effect_kind,
            now_tick: tick,
        };
        let ctx = DecisionContext {
            mode: self.contracts.autonomy.mode,
            manual_override: None,
            global_rules: &global_entries,
            org_rules: &[],
            mission_limits: &[],
            parent_grants: &[],
            require_live_parent_grant: false,
            active_preset: self.contracts.autonomy.active_preset(),
        };
        let decision = resolve_effective_decision(&ctx, &op);
        Ok((
            None,
            Value::Map(vec![
                kv("verdict", sv(decision.verdict.as_str())),
                kv("source", sv(decision.source.as_str())),
                kv("reason", Value::Str(decision.reason)),
                kv(
                    "matched_rule_id",
                    decision.matched_rule_id.map_or(Value::Null, Value::Str),
                ),
                kv("is_branch_target", Value::Bool(branch_target)),
                kv(
                    "defaulted_to_deny",
                    Value::Bool(decision.source == DecisionSource::DefaultDeny),
                ),
            ]),
            String::from("preset_evaluate"),
        ))
    }

    pub(crate) fn exec_agent_preset_decline(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let rec_id = require_str_arg(req, "recommendation_id")?;
        let reason = optional_str_arg(req, "reason")?.unwrap_or("declined_by_human");
        self.contracts
            .autonomy
            .decline_recommendation_id(rec_id, tick, reason)
            .map_err(map_preset_err)?;
        let persisted = serialize_autonomy_state(&self.contracts.autonomy);
        Ok((
            None,
            Value::Map(vec![
                kv("recommendation_id", sv(rec_id)),
                kv("declined", Value::Bool(true)),
                kv("auto_expanded", Value::Bool(false)),
                kv("privilege_changed", Value::Bool(false)),
                kv("serialized_bytes", Value::U64(persisted.len() as u64)),
            ]),
            String::from("preset_decline"),
        ))
    }

    pub(crate) fn exec_agent_preset_revoke(
        &mut self,
        _caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let reason = optional_str_arg(req, "reason")?.unwrap_or("manual_revoke");
        let report = self.contracts.autonomy.revoke_immediately(tick, reason);
        let cancelled: Vec<Value> = report
            .cancelled_job_ids
            .into_iter()
            .map(Value::U64)
            .collect();
        Ok((
            None,
            Value::Map(vec![
                kv("mode", sv(mode_str(self.contracts.autonomy.mode))),
                kv("revoked_tick", Value::U64(report.revoked_tick)),
                kv("cancelled_job_ids", Value::List(cancelled)),
                kv("reason", Value::Str(report.reason)),
            ]),
            String::from("preset_revoke"),
        ))
    }

    pub(crate) fn exec_agent_preset_reset(
        &mut self,
        _caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cancelled = self.contracts.autonomy.reset_to_defaults(tick);
        let ids: Vec<Value> = cancelled.into_iter().map(Value::U64).collect();
        Ok((
            None,
            Value::Map(vec![
                kv("mode", sv(mode_str(self.contracts.autonomy.mode))),
                kv(
                    "active_preset_id",
                    self.contracts
                        .autonomy
                        .active_preset_id
                        .as_ref()
                        .map_or(Value::Null, |id| sv(id)),
                ),
                kv("cancelled_job_ids", Value::List(ids)),
                kv(
                    "declined_preserved",
                    Value::U64(self.contracts.autonomy.declined_recommendations.len() as u64),
                ),
            ]),
            String::from("preset_reset"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::mock_fs::MockFs;
    use rustic_rbus::SubjectId;

    fn admin() -> CallerContext {
        CallerContext {
            subject: SubjectId::new(1, 1),
            is_admin: true,
        }
    }

    fn call(action: &str, args: Vec<(&str, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("agent"),
            action: String::from(action),
            resource: String::from("service:agent"),
            args: args
                .into_iter()
                .map(|(k, v)| (String::from(k), v))
                .collect(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn map_str<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
        let Value::Map(entries) = val else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match (k.as_str(), v) {
            (k2, Value::Str(s)) if k2 == key => Some(s.as_str()),
            _ => None,
        })
    }

    #[test]
    fn preset_rbus_enforces_branch_vs_original_decline_and_revoke() {
        let mut engine = BrokerEngine::new(MockFs::new());

        let list = engine
            .handle_call(admin(), &call("preset_list", vec![]), 10)
            .payload;
        assert_eq!(map_str(&list, "mode"), Some("manual"));

        let preview = engine
            .handle_call(
                admin(),
                &call(
                    "preset_preview",
                    vec![("preset_id", sv("daily-workspace-assistant"))],
                ),
                11,
            )
            .payload;
        assert_eq!(
            map_str(&preview, "schema_version"),
            Some("rustic-autonomy-preset-v1")
        );

        let activated = engine
            .handle_call(
                admin(),
                &call(
                    "preset_activate",
                    vec![
                        ("preset_id", sv("daily-workspace-assistant")),
                        ("mode", sv("delegated")),
                    ],
                ),
                12,
            )
            .payload;
        assert_eq!(map_str(&activated, "mode"), Some("delegated"));

        // Branch edit is allowed; same edit on original file is denied!
        let branch_eval = engine
            .handle_call(
                admin(),
                &call(
                    "preset_evaluate",
                    vec![
                        ("actor", sv("assistant")),
                        ("actor_kind", sv("internal_assistant")),
                        ("path", sv("/missions/7/work/main.rs")),
                        ("action", sv("write")),
                        ("effect_kind", sv("branch_code_edit")),
                    ],
                ),
                13,
            )
            .payload;
        assert_eq!(map_str(&branch_eval, "verdict"), Some("allow_auto"));

        let orig_eval = engine
            .handle_call(
                admin(),
                &call(
                    "preset_evaluate",
                    vec![
                        ("actor", sv("assistant")),
                        ("actor_kind", sv("internal_assistant")),
                        ("path", sv("/work/main.rs")),
                        ("action", sv("write")),
                        ("effect_kind", sv("branch_code_edit")),
                    ],
                ),
                14,
            )
            .payload;
        assert_eq!(map_str(&orig_eval, "verdict"), Some("deny"));

        // Declining a recommendation never expands privileges.
        let declined = engine
            .handle_call(
                admin(),
                &call(
                    "preset_decline",
                    vec![
                        ("recommendation_id", sv("rec-downloads-1")),
                        ("reason", sv("keep_manual")),
                    ],
                ),
                15,
            )
            .payload;
        assert_eq!(
            map_str(&declined, "recommendation_id"),
            Some("rec-downloads-1")
        );

        // Immediate revocation forces Manual mode and denies subsequent branch auto-exec.
        let revoked = engine
            .handle_call(
                admin(),
                &call("preset_revoke", vec![("reason", sv("user_stop"))]),
                16,
            )
            .payload;
        assert_eq!(map_str(&revoked, "mode"), Some("manual"));

        let after_revoke = engine
            .handle_call(
                admin(),
                &call(
                    "preset_evaluate",
                    vec![
                        ("actor", sv("assistant")),
                        ("actor_kind", sv("internal_assistant")),
                        ("path", sv("/missions/7/work/main.rs")),
                        ("action", sv("write")),
                        ("effect_kind", sv("branch_code_edit")),
                    ],
                ),
                17,
            )
            .payload;
        assert_eq!(map_str(&after_revoke, "verdict"), Some("deny"));
        assert_eq!(map_str(&after_revoke, "source"), Some("manual_override"));
    }
}
