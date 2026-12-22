// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` bounded guest-native agent planner and `RBus` executor.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    CallRequest, CallResponse, JsonValue, RBusError, Value, normalize_workspace_path, parse_json,
    serialize_json,
};

/// Default step budget when `max_steps` is omitted from invocation args.
pub const DEFAULT_MAX_STEPS: usize = 4;
/// Hard ceiling on agent execution steps per invocation.
pub const MAX_ALLOWED_STEPS: usize = 16;
/// Model planner HTTP endpoint path on the configured TLS 1.3 provider.
pub const PLAN_ENDPOINT_PATH: &str = "/v1/plan";

/// Parsed invocation configuration passed via the bootstrap argument VMO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentConfig {
    pub provider_host: String,
    pub port: u16,
    pub workspace: String,
    pub file: String,
    pub max_steps: usize,
    pub ip: Option<String>,
}

impl AgentConfig {
    /// Parses space-separated `key=value` configuration tokens:
    /// `provider_host=<h> port=<p> workspace=<w> file=<f> [max_steps=<n>] [ip=<ipv4>]`.
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut provider_host: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut workspace: Option<String> = None;
        let mut file: Option<String> = None;
        let mut max_steps = DEFAULT_MAX_STEPS;
        let mut ip: Option<String> = None;

        for token in raw.split_ascii_whitespace() {
            let Some((key, value)) = token.split_once('=') else {
                return Err("malformed_arg");
            };
            if value.is_empty() {
                return Err("empty_arg_value");
            }
            match key {
                "provider_host" => {
                    if value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                        return Err("invalid_provider_host");
                    }
                    provider_host = Some(String::from(value));
                }
                "port" => {
                    let parsed = value.parse::<u16>().map_err(|_| "invalid_port")?;
                    if parsed == 0 {
                        return Err("invalid_port");
                    }
                    port = Some(parsed);
                }
                "workspace" => {
                    let norm = normalize_workspace_path(value).map_err(|_| "invalid_workspace")?;
                    workspace = Some(norm);
                }
                "file" => {
                    let norm = normalize_workspace_path(value).map_err(|_| "invalid_file")?;
                    file = Some(norm);
                }
                "max_steps" => {
                    let parsed = value.parse::<usize>().map_err(|_| "invalid_max_steps")?;
                    if parsed == 0 || parsed > MAX_ALLOWED_STEPS {
                        return Err("invalid_max_steps");
                    }
                    max_steps = parsed;
                }
                "ip" => {
                    if value.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
                        return Err("invalid_ip");
                    }
                    ip = Some(String::from(value));
                }
                _ => return Err("unknown_arg"),
            }
        }

        Ok(Self {
            provider_host: provider_host.ok_or("missing_provider_host")?,
            port: port.ok_or("missing_port")?,
            workspace: workspace.ok_or("missing_workspace")?,
            file: file.ok_or("missing_file")?,
            max_steps,
            ip,
        })
    }
}

/// Abstract `RBus` call transport consumed by [`execute`].
pub trait AgentRBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
}

/// Structured success report emitted to the guest console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSuccess {
    pub action: String,
    pub path: String,
    pub version: u64,
    pub steps: usize,
}

impl AgentSuccess {
    pub fn format_line(&self) -> String {
        format!(
            "GUEST_AGENT ok action={} path={} version={} steps={}\r\n",
            self.action, self.path, self.version, self.steps
        )
    }
}

/// Structured error report emitted to the guest console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl AgentFailure {
    pub fn format_line(&self) -> String {
        format!(
            "GUEST_AGENT err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PlanAction {
    VfsWrite { path: String, content: String },
    Done,
}

/// Executes the bounded 3-step guest-native agent flow:
/// 1. Read only `config.file` via `vfs.read` (recording optimistic `version`).
/// 2. Post minimized JSON context to `https://<provider_host>:<port>/v1/plan` via `net.https_post`.
/// 3. Parse JSON plan and execute `vfs.write` with `expected_version` and `idempotency_key`.
pub fn execute(
    config: &AgentConfig,
    rbus: &mut impl AgentRBus,
) -> Result<AgentSuccess, AgentFailure> {
    let mut steps = 0usize;

    // Step 1: Read target file via capability-scoped RBus `vfs.read`.
    consume_step(&mut steps, config.max_steps)?;
    let read_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: config.file.clone(),
        args: vec![(String::from("path"), Value::Str(config.file.clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let read_resp = rbus.call(&read_req).map_err(|err| AgentFailure {
        stage: "read",
        reason: String::from(err.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = read_resp.status {
        return Err(AgentFailure {
            stage: "read",
            reason: extract_error_reason(&read_resp, err),
            exit_code: 2,
        });
    }
    let current_content = read_resp
        .payload
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| AgentFailure {
            stage: "read",
            reason: String::from("non_utf8_content"),
            exit_code: 2,
        })?;
    let current_version = read_resp
        .new_version
        .or_else(|| read_resp.payload.get("version").and_then(Value::as_u64))
        .unwrap_or(1);

    // Step 2: Query remote planner over TLS 1.3 sending ONLY selected file context.
    consume_step(&mut steps, config.max_steps)?;
    let plan_request_json = encode_plan_request(
        &config.workspace,
        &config.file,
        current_version,
        current_content,
    );
    let mut net_args: Vec<(String, Value)> = vec![
        (
            String::from("host"),
            Value::Str(config.provider_host.clone()),
        ),
        (String::from("port"), Value::U64(u64::from(config.port))),
        (
            String::from("path"),
            Value::Str(String::from(PLAN_ENDPOINT_PATH)),
        ),
        (String::from("body"), Value::Str(plan_request_json)),
    ];
    if let Some(ref ip) = config.ip {
        net_args.push((String::from("ip"), Value::Str(ip.clone())));
    }
    let plan_req = CallRequest {
        service: String::from("net"),
        action: String::from("https_post"),
        resource: String::from("service:net"),
        args: net_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let plan_resp = rbus.call(&plan_req).map_err(|err| AgentFailure {
        stage: "plan",
        reason: String::from(err.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = plan_resp.status {
        return Err(AgentFailure {
            stage: "plan",
            reason: extract_error_reason(&plan_resp, err),
            exit_code: 3,
        });
    }
    let http_status = plan_resp
        .payload
        .get("status")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if http_status != 200 {
        return Err(AgentFailure {
            stage: "plan",
            reason: format!("http_{http_status}"),
            exit_code: 3,
        });
    }
    let resp_body = plan_resp
        .payload
        .get("body")
        .and_then(Value::as_str)
        .ok_or_else(|| AgentFailure {
            stage: "plan",
            reason: String::from("empty_plan_body"),
            exit_code: 3,
        })?;
    let plan = parse_plan_response(resp_body).map_err(|reason| AgentFailure {
        stage: "plan",
        reason: String::from(reason),
        exit_code: 3,
    })?;

    match plan {
        PlanAction::Done => Ok(AgentSuccess {
            action: String::from("done"),
            path: config.file.clone(),
            version: current_version,
            steps,
        }),
        PlanAction::VfsWrite { path, content } => {
            // Step 3: Execute planned `vfs.write` strictly within kernel-authenticated RBus grant.
            consume_step(&mut steps, config.max_steps)?;
            let expected_version = if path == config.file {
                Some(current_version)
            } else {
                None
            };
            let write_req = CallRequest {
                service: String::from("vfs"),
                action: String::from("write"),
                resource: path.clone(),
                args: vec![
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("content"), Value::Str(content)),
                ],
                expected_version,
                idempotency_key: Some(1),
                confirmed: false,
            };
            let write_resp = rbus.call(&write_req).map_err(|err| AgentFailure {
                stage: "write",
                reason: String::from(err.as_str()),
                exit_code: 4,
            })?;
            if let Err(err) = write_resp.status {
                return Err(AgentFailure {
                    stage: "write",
                    reason: extract_error_reason(&write_resp, err),
                    exit_code: 4,
                });
            }
            let new_version = write_resp
                .new_version
                .or_else(|| write_resp.payload.get("version").and_then(Value::as_u64))
                .unwrap_or(current_version.saturating_add(1));
            Ok(AgentSuccess {
                action: String::from("vfs.write"),
                path,
                version: new_version,
                steps,
            })
        }
    }
}

fn consume_step(steps: &mut usize, max_steps: usize) -> Result<(), AgentFailure> {
    if *steps >= max_steps {
        return Err(AgentFailure {
            stage: "budget",
            reason: String::from("max_steps_exceeded"),
            exit_code: 5,
        });
    }
    *steps += 1;
    Ok(())
}

fn extract_error_reason(resp: &CallResponse, fallback: RBusError) -> String {
    if let Some(detail) = resp.payload.get("error").and_then(Value::as_str) {
        String::from(detail)
    } else {
        String::from(fallback.as_str())
    }
}

fn encode_plan_request(workspace: &str, file: &str, version: u64, content: &str) -> String {
    let ver_i64 = i64::try_from(version).unwrap_or(i64::MAX);
    let obj = JsonValue::Object(vec![
        (
            String::from("workspace"),
            JsonValue::Str(String::from(workspace)),
        ),
        (String::from("file"), JsonValue::Str(String::from(file))),
        (String::from("version"), JsonValue::Int(ver_i64)),
        (
            String::from("content"),
            JsonValue::Str(String::from(content)),
        ),
    ]);
    serialize_json(&obj)
}

fn parse_plan_response(raw: &str) -> Result<PlanAction, &'static str> {
    let json = parse_json(raw).map_err(|_| "invalid_json")?;
    let action = json
        .get("action")
        .and_then(JsonValue::as_str)
        .ok_or("missing_action")?;
    match action {
        "done" => Ok(PlanAction::Done),
        "vfs.write" => {
            let path = json
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_write_path")?;
            let content = json
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or("missing_write_content")?;
            if path.is_empty() {
                return Err("invalid_write_path");
            }
            Ok(PlanAction::VfsWrite {
                path: String::from(path),
                content: String::from(content),
            })
        }
        _ => Err("unsupported_action"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct ScriptedRBus {
        calls: Vec<CallRequest>,
        responses: VecDeque<Result<CallResponse, RBusError>>,
    }

    impl ScriptedRBus {
        fn new(responses: Vec<Result<CallResponse, RBusError>>) -> Self {
            Self {
                calls: Vec::new(),
                responses: responses.into_iter().collect(),
            }
        }
    }

    impl AgentRBus for ScriptedRBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            self.responses.pop_front().expect("unexpected RBus call")
        }
    }

    fn sample_config() -> AgentConfig {
        AgentConfig::parse(
            "provider_host=model.rustic.test port=8443 workspace=/work/agent file=/work/agent/task.txt max_steps=4 ip=10.0.2.2",
        )
        .unwrap()
    }

    #[test]
    fn parses_valid_config_and_rejects_malformed_inputs() {
        let cfg = sample_config();
        assert_eq!(cfg.provider_host, "model.rustic.test");
        assert_eq!(cfg.port, 8443);
        assert_eq!(cfg.workspace, "/work/agent");
        assert_eq!(cfg.file, "/work/agent/task.txt");
        assert_eq!(cfg.max_steps, 4);
        assert_eq!(cfg.ip.as_deref(), Some("10.0.2.2"));

        assert!(AgentConfig::parse("provider_host=a port=0 workspace=/w file=/w/f").is_err());
        assert!(AgentConfig::parse("provider_host=a port=443 workspace=../bad file=/w/f").is_err());
        assert!(
            AgentConfig::parse("provider_host=a port=443 workspace=/w file=/w/f max_steps=0")
                .is_err()
        );
        assert!(
            AgentConfig::parse("provider_host=a port=443 workspace=/w file=/w/f extra=1").is_err()
        );
    }

    #[test]
    fn executes_minimized_read_plan_write_cycle_with_optimistic_version() {
        let cfg = sample_config();
        let mut rbus = ScriptedRBus::new(vec![
            Ok(CallResponse {
                status: Ok(()),
                new_version: Some(1),
                payload: Value::Map(vec![
                    (
                        String::from("content"),
                        Value::Str(String::from("todo: greet\n")),
                    ),
                    (String::from("version"), Value::U64(1)),
                ]),
                audit_seq: 1,
            }),
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (
                        String::from("body"),
                        Value::Str(String::from(
                            r#"{"action":"vfs.write","path":"/work/agent/task.txt","content":"done: hello from agent\n"}"#,
                        )),
                    ),
                ]),
                audit_seq: 2,
            }),
            Ok(CallResponse {
                status: Ok(()),
                new_version: Some(2),
                payload: Value::Map(vec![(String::from("version"), Value::U64(2))]),
                audit_seq: 3,
            }),
        ]);

        let ok = execute(&cfg, &mut rbus).expect("agent should succeed");
        assert_eq!(ok.action, "vfs.write");
        assert_eq!(ok.path, "/work/agent/task.txt");
        assert_eq!(ok.version, 2);
        assert_eq!(ok.steps, 3);
        assert_eq!(
            ok.format_line(),
            "GUEST_AGENT ok action=vfs.write path=/work/agent/task.txt version=2 steps=3\r\n"
        );

        assert_eq!(rbus.calls.len(), 3);
        assert_eq!(rbus.calls[0].service, "vfs");
        assert_eq!(rbus.calls[0].action, "read");

        // Verify data minimization: POST body contains ONLY selected workspace/file/version/content.
        assert_eq!(rbus.calls[1].service, "net");
        assert_eq!(rbus.calls[1].action, "https_post");
        let posted = rbus.calls[1].arg("body").and_then(Value::as_str).unwrap();
        let parsed = parse_json(posted).unwrap();
        assert_eq!(
            parsed.get("file").and_then(JsonValue::as_str),
            Some("/work/agent/task.txt")
        );
        assert_eq!(
            parsed.get("content").and_then(JsonValue::as_str),
            Some("todo: greet\n")
        );
        assert_eq!(parsed.get("version").and_then(JsonValue::as_u64), Some(1));

        // Verify optimistic concurrency and idempotency on vfs.write.
        assert_eq!(rbus.calls[2].service, "vfs");
        assert_eq!(rbus.calls[2].action, "write");
        assert_eq!(rbus.calls[2].expected_version, Some(1));
        assert_eq!(rbus.calls[2].idempotency_key, Some(1));
    }

    #[test]
    fn handles_broker_denial_provider_outage_and_step_budget_gracefully() {
        let cfg = sample_config();

        // 1. Out-of-scope write suggested by model is cleanly denied by broker.
        let mut rbus_denied = ScriptedRBus::new(vec![
            Ok(CallResponse {
                status: Ok(()),
                new_version: Some(1),
                payload: Value::Map(vec![(
                    String::from("content"),
                    Value::Str(String::from("task")),
                )]),
                audit_seq: 1,
            }),
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (
                        String::from("body"),
                        Value::Str(String::from(
                            r#"{"action":"vfs.write","path":"/etc/pkg/trusted.pub","content":"evil"}"#,
                        )),
                    ),
                ]),
                audit_seq: 2,
            }),
            Ok(CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Null,
                audit_seq: 3,
            }),
        ]);
        let err = execute(&cfg, &mut rbus_denied).unwrap_err();
        assert_eq!(err.stage, "write");
        assert_eq!(err.reason, "denied");
        assert_ne!(err.exit_code, 0);

        // 2. Provider TLS/egress error is surfaced cleanly without panic.
        let mut rbus_outage = ScriptedRBus::new(vec![
            Ok(CallResponse {
                status: Ok(()),
                new_version: Some(1),
                payload: Value::Map(vec![(
                    String::from("content"),
                    Value::Str(String::from("task")),
                )]),
                audit_seq: 1,
            }),
            Ok(CallResponse {
                status: Err(RBusError::Denied),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("error"),
                    Value::Str(String::from("egress_denied")),
                )]),
                audit_seq: 2,
            }),
        ]);
        let outage = execute(&cfg, &mut rbus_outage).unwrap_err();
        assert_eq!(outage.stage, "plan");
        assert_eq!(outage.reason, "egress_denied");

        // 3. Step budget of 2 stops before step 3 (vfs.write).
        let mut tight_cfg = sample_config();
        tight_cfg.max_steps = 2;
        let mut rbus_budget = ScriptedRBus::new(vec![
            Ok(CallResponse {
                status: Ok(()),
                new_version: Some(1),
                payload: Value::Map(vec![(
                    String::from("content"),
                    Value::Str(String::from("task")),
                )]),
                audit_seq: 1,
            }),
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("status"), Value::U64(200)),
                    (
                        String::from("body"),
                        Value::Str(String::from(
                            r#"{"action":"vfs.write","path":"/work/agent/task.txt","content":"x"}"#,
                        )),
                    ),
                ]),
                audit_seq: 2,
            }),
        ]);
        let budget_err = execute(&tight_cfg, &mut rbus_budget).unwrap_err();
        assert_eq!(budget_err.stage, "budget");
        assert_eq!(budget_err.reason, "max_steps_exceeded");
        assert_eq!(rbus_budget.calls.len(), 2);
    }
}
