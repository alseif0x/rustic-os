// SPDX-License-Identifier: Apache-2.0
//! M85 On-Device Quantized Q8 Local AI (`ai.*`) RBus service handlers and schema.

use alloc::{string::String, vec, vec::Vec};

use rustic_ai_local::{ENGINE_NAME, infer, model_info, plan_mission};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, ServiceDesc, Value};

use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, optional_str_arg, require_str_arg};

/// Cumulative broker telemetry for on-device quantized Q8 inference calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalAiStats {
    pub(crate) inferences_run: u64,
    pub(crate) total_macs: u64,
    pub(crate) total_tokens: u64,
}

impl LocalAiStats {
    pub(crate) const fn new() -> Self {
        Self {
            inferences_run: 0,
            total_macs: 0,
            total_tokens: 0,
        }
    }

    fn record(&mut self, macs: usize, tokens: usize) {
        self.inferences_run = self.inferences_run.saturating_add(1);
        self.total_macs = self.total_macs.saturating_add(macs as u64);
        self.total_tokens = self.total_tokens.saturating_add(tokens as u64);
    }
}

fn param(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

fn kv_str(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}

fn kv_u64(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}

fn kv_bool(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}

/// Returns the first-party `ai` service schema descriptor (`ai.info`, `ai.infer`, `ai.plan_mission`).
pub(super) fn ai_service_desc() -> ServiceDesc {
    ServiceDesc {
        name: String::from("ai"),
        version: String::from("0.1.0"),
        description: String::from(
            "On-device offline quantized Q8 local AI inference and CoW mission planner",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("info"),
                description: String::from(
                    "Return embedded Q8 model dimensions, quantization format, and inference telemetry",
                ),
                required_action: ActionMask::READ,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("infer"),
                description: String::from(
                    "Run offline quantized Q8 intent classification and response generation",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    param("prompt", ParamType::Str, true, "User prompt text"),
                    param("context", ParamType::Str, false, "Optional context"),
                ],
            },
            ActionDesc {
                name: String::from("plan_mission"),
                description: String::from(
                    "Generate a structured offline CoW mission plan for a goal and workspace scope",
                ),
                required_action: ActionMask::READ,
                params: vec![
                    param("goal", ParamType::Str, true, "Mission goal description"),
                    param(
                        "scope",
                        ParamType::Str,
                        false,
                        "Workspace scope (default /work)",
                    ),
                ],
            },
        ],
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_ai_info(&self) -> Result<ExecSuccess, ExecFailure> {
        let info = model_info();
        let payload = Value::Map(vec![
            kv_str("engine", info.engine),
            kv_str("quant_format", info.quant_format),
            kv_bool("offline", info.offline),
            kv_u64("params", info.params as u64),
            kv_u64("input_dim", info.input_dim as u64),
            kv_u64("hidden_dim", info.hidden_dim as u64),
            kv_u64("intents", info.intents as u64),
            kv_u64("inferences_run", self.ai_stats.inferences_run),
            kv_u64("total_macs", self.ai_stats.total_macs),
            kv_u64("total_tokens", self.ai_stats.total_tokens),
        ]);
        Ok((None, payload, String::from("service:ai")))
    }

    pub(super) fn exec_ai_infer(&mut self, req: &CallRequest) -> Result<ExecSuccess, ExecFailure> {
        let prompt = require_str_arg(req, "prompt")?;
        let context = optional_str_arg(req, "context")?;
        let res = infer(prompt, context);
        self.ai_stats.record(res.macs, res.tokens_generated);
        let suggested = res.suggested_tool.map_or(Value::Null, Value::Str);
        let payload = Value::Map(vec![
            kv_str("engine", ENGINE_NAME),
            kv_str("quant_format", res.quant_format),
            kv_bool("offline", res.offline),
            kv_str("intent", res.intent.as_str()),
            kv_u64("confidence_pct", u64::from(res.confidence_pct)),
            (String::from("reply"), Value::Str(res.reply)),
            (String::from("suggested_tool"), suggested),
            kv_u64("tokens", res.tokens_generated as u64),
            kv_u64("macs", res.macs as u64),
        ]);
        Ok((None, payload, String::from("service:ai")))
    }

    pub(super) fn exec_ai_plan_mission(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let goal = require_str_arg(req, "goal")?;
        let scope = optional_str_arg(req, "scope")?.unwrap_or("/work");
        let plan = plan_mission(goal, scope);
        let tokens = plan.summary.split_whitespace().count()
            + plan
                .steps
                .iter()
                .map(|s| s.split_whitespace().count())
                .sum::<usize>();
        self.ai_stats.record(plan.macs, tokens);
        let steps_val = Value::List(plan.steps.into_iter().map(Value::Str).collect());
        let payload = Value::Map(vec![
            (String::from("goal"), Value::Str(plan.goal)),
            (String::from("scope"), Value::Str(plan.scope)),
            kv_str("intent", plan.intent.as_str()),
            kv_u64("confidence_pct", u64::from(plan.confidence_pct)),
            (String::from("summary"), Value::Str(plan.summary)),
            (String::from("steps"), steps_val),
            kv_u64("macs", plan.macs as u64),
            kv_bool("offline", true),
        ]);
        Ok((None, payload, String::from("service:ai")))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests_core::{ADMIN, AGENT, seeded_engine};
    use super::*;
    use rustic_rbus::{
        AutonomyMode, ConfirmationPolicy, GrantIssuePayload, RBusError, ResourceScope,
    };

    fn ai_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
        CallRequest {
            service: String::from("ai"),
            action: String::from(action),
            resource: String::from("service:ai"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn grant_service(
        engine: &mut BrokerEngine<super::super::mock_fs::MockFs>,
        service: &str,
        actions: ActionMask,
        tick: u64,
    ) {
        engine
            .handle_grant_issue(
                ADMIN,
                GrantIssuePayload {
                    subject: AGENT.subject,
                    scope: ResourceScope::Service(String::from(service)),
                    actions,
                    autonomy: AutonomyMode::Delegated,
                    confirmation: ConfirmationPolicy::None,
                    expires_tick: Some(1000),
                    snapshot_name: None,
                },
                tick,
            )
            .unwrap();
    }

    #[test]
    fn ai_service_enforces_service_ai_grant_and_tracks_inference_stats() {
        let mut engine = seeded_engine();

        // Non-admin caller without `service:ai` grant is strictly denied.
        assert_eq!(
            engine
                .handle_call(AGENT, &ai_req("info", Vec::new()), 10)
                .status,
            Err(RBusError::Denied)
        );

        // Granting `service:llm` must NOT authorize `service:ai`.
        grant_service(&mut engine, "llm", ActionMask::READ | ActionMask::WRITE, 11);
        let still_denied = engine.handle_call(
            AGENT,
            &ai_req("infer", vec![kv_str("prompt", "check wifi")]),
            12,
        );
        assert_eq!(still_denied.status, Err(RBusError::Denied));

        // Granting `service:ai` with ActionMask::READ unlocks info, infer, and plan_mission.
        grant_service(&mut engine, "ai", ActionMask::READ, 13);

        let info0 = engine.handle_call(AGENT, &ai_req("info", Vec::new()), 14);
        assert_eq!(info0.status, Ok(()));
        assert_eq!(
            info0.payload.get("engine").and_then(Value::as_str),
            Some("rustic-ai-local-q8")
        );
        assert_eq!(
            info0.payload.get("quant_format").and_then(Value::as_str),
            Some("Q8_0")
        );
        assert_eq!(
            info0.payload.get("offline").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            info0.payload.get("params").and_then(Value::as_u64),
            Some(2344)
        );
        assert_eq!(
            info0.payload.get("inferences_run").and_then(Value::as_u64),
            Some(0)
        );

        let infer_resp = engine.handle_call(
            AGENT,
            &ai_req(
                "infer",
                vec![kv_str(
                    "prompt",
                    "check cpu memory telemetry and acpi power",
                )],
            ),
            15,
        );
        assert_eq!(infer_resp.status, Ok(()));
        assert_eq!(
            infer_resp.payload.get("intent").and_then(Value::as_str),
            Some("system_diag")
        );
        assert_eq!(
            infer_resp.payload.get("macs").and_then(Value::as_u64),
            Some(2304)
        );
        assert!(
            infer_resp
                .payload
                .get("tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        );

        let plan_resp = engine.handle_call(
            AGENT,
            &ai_req(
                "plan_mission",
                vec![kv_str("goal", "refactor workspace configs safely")],
            ),
            16,
        );
        assert_eq!(plan_resp.status, Ok(()));
        assert_eq!(
            plan_resp.payload.get("scope").and_then(Value::as_str),
            Some("/work")
        );
        assert!(
            plan_resp
                .payload
                .get("steps")
                .and_then(Value::as_list)
                .map_or(0, <[Value]>::len)
                >= 4
        );

        let info1 = engine.handle_call(AGENT, &ai_req("info", Vec::new()), 17);
        assert_eq!(info1.status, Ok(()));
        assert_eq!(
            info1.payload.get("inferences_run").and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            info1.payload.get("total_macs").and_then(Value::as_u64),
            Some(4608)
        );
        assert!(
            info1
                .payload
                .get("total_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        );
    }
}
