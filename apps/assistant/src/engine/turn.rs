// SPDX-License-Identifier: Apache-2.0
//! Step-driven non-blocking turn state machine, real 20-tool execution via
//! `crates/agent-tools::ToolExecutor`, and host-bound credential resolution.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent_tools::{
    CANONICAL_TOOLS, ToolExecutor, ToolSpec, execute_tool, filter_tools_for_grants, find_tool,
    query_self_grants,
};
use rustic_net::SseDecoder;
use rustic_rbus::{JsonValue, serialize_json, value_to_json};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::app::AssistantBus;
use crate::client::{ToolCall, parse_named_tool};
use crate::providers::{
    AgentMessage, ModelToolCall, ProviderTurnReply, StreamTurnAccumulator, encode_provider_request,
    extract_provider_error_message, parse_non_streaming_provider_json,
};
use crate::tools::{PendingApproval, execute_os_tool};

use super::AssistantEngine;
use super::budget::BudgetExceeded;
use super::prompt::{build_system_prompt, tool_returns_untrusted_data, wrap_untrusted_data};

const MAX_STREAM_EMPTY_POLLS: usize = 6_000;
const MAX_ERROR_BODY_BYTES: usize = 2048;

/// Adapts [`AssistantBus`] to [`rustic_agent_tools::ToolExecutor`].
pub struct BusToolAdapter<'a, B: AssistantBus> {
    pub bus: &'a mut B,
}

impl<B: AssistantBus> ToolExecutor for BusToolAdapter<'_, B> {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.bus.call(req)
    }
}

/// Why an active turn paused and can be resumed via `[Resume]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PauseReason {
    UserCancelled,
    BudgetExceeded(BudgetExceeded),
}

impl PauseReason {
    pub fn summary(&self) -> String {
        match self {
            Self::UserCancelled => String::from("Cancelled — click Resume to continue"),
            Self::BudgetExceeded(b) => format!("{} — click Resume to continue", b.describe()),
        }
    }
}

/// Non-blocking state of one assistant execution turn.
pub enum TurnPhase {
    Idle,
    StartingRequest,
    Streaming {
        stream_id: u64,
        proto: String,
        headers_ready: bool,
        status_code: u16,
        sse: SseDecoder,
        acc: StreamTurnAccumulator,
        stream_line_idx: Option<usize>,
        error_body: String,
        empty_polls: usize,
    },
    ExecutingTools {
        queue: VecDeque<ModelToolCall>,
        results: Vec<AgentMessage>,
        saw_sse: bool,
        any_canonical: bool,
    },
    WaitingApproval,
    Paused(PauseReason),
    Completed,
    Failed(String),
}

/// Outcome of a single non-blocking [`AssistantEngine::step`] tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineStepResult {
    /// `true` when transcript, status, budget, or phase changed and the UI should re-render.
    pub dirty: bool,
    /// `true` when the engine is waiting on network I/O and the UI loop may sleep briefly.
    pub wait_for_io: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthResolution {
    /// Broker injects the secret header directly after enforcing `allowed_hosts` matching.
    BrokerCredential(String),
    /// Direct legacy header value ONLY when target host strictly matches provider canonical hosts.
    DirectKey(String),
    /// No credentials attached (local fixture, Ollama, or mismatched host).
    None,
}

impl AssistantEngine {
    /// Executes one bounded non-blocking step of the active turn, returning immediately so
    /// the UI event loop stays responsive to input, `[Cancel]`, and `[Resume]`.
    pub fn step(&mut self, bus: &mut impl AssistantBus) -> EngineStepResult {
        let now = bus.clock_ticks();
        if self.is_active() {
            self.budget.update_clock(now);
            if let Err(exceeded) = self.budget.check_running() {
                self.pause_with(PauseReason::BudgetExceeded(exceeded), now);
                return EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                };
            }
        }

        match self.phase {
            TurnPhase::Idle
            | TurnPhase::WaitingApproval
            | TurnPhase::Paused(_)
            | TurnPhase::Completed
            | TurnPhase::Failed(_) => EngineStepResult {
                dirty: false,
                wait_for_io: true,
            },
            TurnPhase::StartingRequest => self.step_starting_request(bus),
            TurnPhase::Streaming { .. } => self.step_streaming(bus),
            TurnPhase::ExecutingTools { .. } => self.step_executing_tool(bus),
        }
    }

    pub(crate) fn pause_with(&mut self, reason: PauseReason, now_tick: u64) {
        self.budget.pause(now_tick);
        let msg = reason.summary();
        self.push_line(format!("[Paused] {msg}"));
        self.status_line = msg;
        self.phase = TurnPhase::Paused(reason);
    }

    pub(crate) fn fail_explicit(&mut self, reason: String, now_tick: u64) {
        self.budget.pause(now_tick);
        self.push_line(format!("Error: {reason}"));
        self.status_line = format!("Error: {reason}");
        self.phase = TurnPhase::Failed(reason);
    }

    /// Queries active broker grants to expose only authorized canonical tools, falling back
    /// to the full 20-tool catalog when running against a mock bus without `agent.grants`.
    pub(crate) fn resolve_permitted_tools(
        &mut self,
        bus: &mut impl AssistantBus,
    ) -> Vec<&'static ToolSpec> {
        let mut adapter = BusToolAdapter { bus };
        match query_self_grants(&mut adapter) {
            Ok(snapshot) => filter_tools_for_grants(&snapshot.grants, snapshot.now_tick),
            Err(RBusError::NotFound | RBusError::Unsupported) => CANONICAL_TOOLS.iter().collect(),
            Err(_) => {
                // Always keep minimum safe session + permission tools available on transient errors.
                filter_tools_for_grants(&[], 0)
            }
        }
    }

    /// Resolves host-bound authentication for `(self.provider, self.endpoint.host)`.
    ///
    /// Never leaks provider A's key to provider B:
    /// 1. Prefers broker-side host-bound credential injection (`keyring.list` + `credential` arg)
    ///    when a binding matches both `self.provider` and `self.endpoint.host`.
    /// 2. Falls back to legacy `keyring.get` ONLY when `self.endpoint.host` strictly matches
    ///    `self.provider.canonical_hosts()`.
    pub(crate) fn resolve_auth_for_current_endpoint(
        &self,
        bus: &mut impl AssistantBus,
    ) -> AuthResolution {
        if self.endpoint.use_vsock {
            return AuthResolution::None;
        }
        let target_host = self.endpoint.host.trim();
        if target_host.is_empty() {
            return AuthResolution::None;
        }

        // 1. Inspect host-bound credentials via `keyring.list` (never exposes raw secrets).
        let list_req = CallRequest {
            service: String::from("keyring"),
            action: String::from("list"),
            resource: String::from("service:keyring"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&list_req)
            && resp.status.is_ok()
            && let Some(creds) = resp.payload.get("credentials").and_then(Value::as_list)
        {
            for cred in creds {
                let Some(name) = cred.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if !self.provider.matches_credential_name(name) {
                    continue;
                }
                let host_allowed = cred
                    .get("allowed_hosts")
                    .and_then(Value::as_list)
                    .is_some_and(|hosts| {
                        hosts.iter().any(|h| {
                            h.as_str()
                                .is_some_and(|s| s.eq_ignore_ascii_case(target_host))
                        })
                    });
                if host_allowed {
                    return AuthResolution::BrokerCredential(String::from(name));
                }
            }
        }

        // 2. Legacy plain keyring fallback ONLY on the provider's canonical API host.
        if !self.provider.matches_canonical_host(target_host) {
            return AuthResolution::None;
        }
        let get_req = CallRequest {
            service: String::from("keyring"),
            action: String::from("get"),
            resource: String::from("service:keyring"),
            args: vec![
                (String::from("app"), Value::Str(String::from("assistant"))),
                (
                    String::from("key"),
                    Value::Str(String::from(self.provider.keyring_key())),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&get_req)
            && resp.status.is_ok()
            && let Some(val) = resp
                .payload
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            return AuthResolution::DirectKey(String::from(val));
        }

        AuthResolution::None
    }

    fn step_starting_request(&mut self, bus: &mut impl AssistantBus) -> EngineStepResult {
        let now = bus.clock_ticks();
        if let Err(exceeded) = self.budget.check_next_turn() {
            self.pause_with(PauseReason::BudgetExceeded(exceeded), now);
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }

        self.budget.record_turn();

        // Explicit opt-in offline test fixture mode ONLY (never silent fallback on real providers).
        if self.offline_fixture {
            let reply_text = String::from("Offline mock fixture response ready.");
            self.budget.record_text_bytes(reply_text.len());
            self.push_line(format!("AI [Mock]: {reply_text}"));
            self.history.push(AgentMessage::Assistant {
                content: reply_text,
                tool_calls: Vec::new(),
            });
            self.status_line = String::from("Mock fixture turn complete");
            self.budget.pause(now);
            self.phase = TurnPhase::Completed;
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }

        let tools = self.resolve_permitted_tools(bus);
        let tool_names: Vec<&str> = tools.iter().map(|t| t.name).collect();
        let ctx_summary = format!(
            "workspace=/work provider={} model={} mission_id={} turn={}/{}",
            self.provider.as_str(),
            self.model,
            self.mission.mission_id,
            self.budget.turns_used,
            self.budget.max_turns,
        );
        let system_prompt = build_system_prompt(&ctx_summary, &tool_names);
        let body = encode_provider_request(
            self.provider,
            &self.model,
            &system_prompt,
            &self.history,
            &tools,
            true,
        );
        self.budget.record_text_bytes(body.len());

        if self.endpoint.use_vsock {
            return self.execute_vsock_request(&body, bus);
        }

        let auth = self.resolve_auth_for_current_endpoint(bus);
        let (headers, credential_arg) = match auth {
            AuthResolution::BrokerCredential(cred) => {
                (self.provider.build_headers(None), Some(cred))
            }
            AuthResolution::DirectKey(key) => (self.provider.build_headers(Some(&key)), None),
            AuthResolution::None => (self.provider.build_headers(None), None),
        };

        let mut start_args = vec![
            (String::from("host"), Value::Str(self.endpoint.host.clone())),
            (
                String::from("port"),
                Value::U64(u64::from(self.endpoint.port)),
            ),
            (String::from("path"), Value::Str(self.endpoint.path.clone())),
            (String::from("headers"), Value::Str(headers.clone())),
            (String::from("body"), Value::Str(body.clone())),
        ];
        if let Some(ref ip) = self.ip {
            start_args.push((String::from("ip"), Value::Str(ip.clone())));
        }
        if let Some(ref cred) = credential_arg {
            start_args.push((String::from("credential"), Value::Str(cred.clone())));
        }

        let start_req = CallRequest {
            service: String::from("net"),
            action: String::from("https_stream_start"),
            resource: String::from("service:net"),
            args: start_args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };

        match bus.call(&start_req) {
            Ok(resp) if resp.status.is_ok() => {
                let status_code = resp
                    .payload
                    .get("status")
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .unwrap_or(0);
                let stream_id = resp
                    .payload
                    .get("stream_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let headers_ready = resp
                    .payload
                    .get("headers_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(status_code != 0);
                let proto = String::from(
                    resp.payload
                        .get("proto")
                        .and_then(Value::as_str)
                        .unwrap_or(if headers_ready { "https" } else { "pending" }),
                );

                if stream_id == 0 {
                    let msg = if status_code != 0 {
                        format!("Model HTTP {status_code}")
                    } else {
                        String::from("Stream start failed: missing stream_id")
                    };
                    self.fail_explicit(msg, bus.clock_ticks());
                    return EngineStepResult {
                        dirty: true,
                        wait_for_io: false,
                    };
                }

                self.status_line = if headers_ready {
                    format!(
                        "Streaming {} [{}] ({proto})...",
                        self.provider.label(),
                        self.model
                    )
                } else {
                    format!(
                        "Connecting {} [{}] (waiting for model)...",
                        self.provider.label(),
                        self.model
                    )
                };
                self.phase = TurnPhase::Streaming {
                    stream_id,
                    proto,
                    headers_ready,
                    status_code,
                    sse: SseDecoder::new(),
                    acc: StreamTurnAccumulator::new(self.provider),
                    stream_line_idx: None,
                    error_body: String::new(),
                    empty_polls: 0,
                };
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
            Err(RBusError::NotFound | RBusError::Unsupported) => {
                self.execute_https_post_fallback(&body, &headers, credential_arg.as_deref(), bus)
            }
            Ok(resp)
                if matches!(
                    resp.status,
                    Err(RBusError::NotFound | RBusError::Unsupported)
                ) =>
            {
                self.execute_https_post_fallback(&body, &headers, credential_arg.as_deref(), bus)
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(RBusError::Io);
                let detail = resp
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| err.as_str());
                self.fail_explicit(
                    format!("Model request denied/failed: {detail}"),
                    bus.clock_ticks(),
                );
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
            Err(err) => {
                self.fail_explicit(
                    format!("Model network error: {}", err.as_str()),
                    bus.clock_ticks(),
                );
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
        }
    }

    fn execute_vsock_request(
        &mut self,
        body: &str,
        bus: &mut impl AssistantBus,
    ) -> EngineStepResult {
        let req = CallRequest {
            service: String::from("llm"),
            action: String::from("complete"),
            resource: String::from("service:llm"),
            args: vec![(String::from("body"), Value::Str(String::from(body)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(r) => r,
            Err(err) => {
                self.fail_explicit(
                    format!("Local LLM transport error: {}", err.as_str()),
                    bus.clock_ticks(),
                );
                return EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                };
            }
        };
        if let Err(err) = resp.status {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| err.as_str());
            self.fail_explicit(format!("Local LLM failed: {detail}"), bus.clock_ticks());
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }
        let status_code = resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let resp_body = resp
            .payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("");
        if status_code != 200 {
            let detail = extract_provider_error_message(resp_body)
                .map(|m| format!("Local LLM HTTP {status_code}: {m}"))
                .unwrap_or_else(|| format!("Local LLM HTTP {status_code}"));
            self.fail_explicit(detail, bus.clock_ticks());
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }
        self.budget.record_text_bytes(resp_body.len());
        match parse_non_streaming_provider_json(resp_body, self.provider) {
            Ok(parsed) => self.handle_completed_model_reply(parsed, false, None, bus.clock_ticks()),
            Err(reason) => {
                self.fail_explicit(format!("Model parse error: {reason}"), bus.clock_ticks());
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
        }
    }

    fn execute_https_post_fallback(
        &mut self,
        body: &str,
        headers: &str,
        credential: Option<&str>,
        bus: &mut impl AssistantBus,
    ) -> EngineStepResult {
        let mut args = vec![
            (String::from("host"), Value::Str(self.endpoint.host.clone())),
            (
                String::from("port"),
                Value::U64(u64::from(self.endpoint.port)),
            ),
            (String::from("path"), Value::Str(self.endpoint.path.clone())),
            (String::from("headers"), Value::Str(String::from(headers))),
            (String::from("body"), Value::Str(String::from(body))),
        ];
        if let Some(ref ip) = self.ip {
            args.push((String::from("ip"), Value::Str(ip.clone())));
        }
        if let Some(cred) = credential {
            args.push((String::from("credential"), Value::Str(String::from(cred))));
        }
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("https_post"),
            resource: String::from("service:net"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(r) => r,
            Err(err) => {
                self.fail_explicit(
                    format!("Model network error: {}", err.as_str()),
                    bus.clock_ticks(),
                );
                return EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                };
            }
        };
        if let Err(err) = resp.status {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| err.as_str());
            self.fail_explicit(
                format!("Model request denied/failed: {detail}"),
                bus.clock_ticks(),
            );
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }
        let status_code = resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let resp_body = resp
            .payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("");
        if status_code != 200 {
            let detail = extract_provider_error_message(resp_body)
                .map(|m| format!("Model HTTP {status_code}: {m}"))
                .unwrap_or_else(|| format!("Model HTTP {status_code}"));
            self.fail_explicit(detail, bus.clock_ticks());
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }
        self.budget.record_text_bytes(resp_body.len());
        let mut sse = SseDecoder::new();
        let mut acc = StreamTurnAccumulator::new(self.provider);
        acc.record_raw(resp_body);
        if let Ok(events) = sse.feed(resp_body.as_bytes()) {
            for ev in events {
                let _ = acc.push_event(&ev);
            }
        }
        for ev in sse.finish() {
            let _ = acc.push_event(&ev);
        }
        match acc.finalize() {
            Ok(parsed) => {
                self.handle_completed_model_reply(parsed, acc.saw_sse, None, bus.clock_ticks())
            }
            Err(reason) => {
                self.fail_explicit(format!("Model parse error: {reason}"), bus.clock_ticks());
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
        }
    }

    fn step_streaming(&mut self, bus: &mut impl AssistantBus) -> EngineStepResult {
        let TurnPhase::Streaming { stream_id, .. } = self.phase else {
            return EngineStepResult {
                dirty: false,
                wait_for_io: true,
            };
        };

        let poll_req = CallRequest {
            service: String::from("net"),
            action: String::from("https_stream_poll"),
            resource: String::from("service:net"),
            args: vec![(String::from("stream_id"), Value::U64(stream_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let poll_resp = match bus.call(&poll_req) {
            Ok(r) => r,
            Err(err) => {
                self.fail_explicit(
                    format!("Stream poll error: {}", err.as_str()),
                    bus.clock_ticks(),
                );
                return EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                };
            }
        };
        if let Err(err) = poll_resp.status {
            let detail = poll_resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| err.as_str());
            self.fail_explicit(format!("Stream error: {detail}"), bus.clock_ticks());
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }

        let poll_status = poll_resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0);
        let poll_headers_ready = poll_resp
            .payload
            .get("headers_ready")
            .and_then(Value::as_bool)
            .unwrap_or(poll_status != 0);
        let poll_proto = poll_resp.payload.get("proto").and_then(Value::as_str);
        let chunk = poll_resp
            .payload
            .get("chunk")
            .and_then(Value::as_str)
            .unwrap_or("");
        let done = poll_resp
            .payload
            .get("done")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut dirty = false;
        let mut painted_text: Option<String> = None;
        let mut line_idx_snapshot: Option<usize> = None;
        let mut finalize_ready = false;
        let mut http_error: Option<String> = None;
        let mut proto_label = String::new();
        let mut chunk_was_empty = chunk.is_empty();

        if let TurnPhase::Streaming {
            proto,
            headers_ready,
            status_code,
            sse,
            acc,
            stream_line_idx,
            error_body,
            empty_polls,
            ..
        } = &mut self.phase
        {
            if !*headers_ready && (poll_headers_ready || poll_status != 0) {
                *headers_ready = true;
                if poll_status != 0 {
                    *status_code = poll_status;
                }
                if let Some(p) = poll_proto
                    && !p.is_empty()
                {
                    *proto = String::from(p);
                }
                dirty = true;
            }
            proto_label = proto.clone();

            if *headers_ready && *status_code != 0 && *status_code != 200 {
                if !chunk.is_empty() && error_body.len() + chunk.len() <= MAX_ERROR_BODY_BYTES {
                    error_body.push_str(chunk);
                }
                if done {
                    let msg = extract_provider_error_message(error_body)
                        .map(|m| format!("Model HTTP {}: {m}", *status_code))
                        .unwrap_or_else(|| format!("Model HTTP {}", *status_code));
                    http_error = Some(msg);
                }
            } else if !chunk.is_empty() {
                *empty_polls = 0;
                chunk_was_empty = false;
                self.budget.record_text_bytes(chunk.len());
                acc.record_raw(chunk);
                if let Ok(events) = sse.feed(chunk.as_bytes()) {
                    let mut painted = false;
                    for ev in events {
                        if acc.push_event(&ev).is_some() {
                            self.streamed_chunks += 1;
                            painted = true;
                        }
                    }
                    if painted {
                        painted_text = Some(acc.text.clone());
                        line_idx_snapshot = *stream_line_idx;
                        dirty = true;
                    }
                }
            } else if !done {
                *empty_polls = empty_polls.saturating_add(1);
                if *empty_polls >= MAX_STREAM_EMPTY_POLLS {
                    http_error = Some(String::from("Stream poll limit reached (timeout)"));
                }
            }

            if http_error.is_none() && (done || sse.is_done()) {
                for ev in sse.finish() {
                    if acc.push_event(&ev).is_some() {
                        self.streamed_chunks += 1;
                    }
                }
                finalize_ready = true;
            }
        }

        if let Some(err_msg) = http_error {
            self.fail_explicit(err_msg, bus.clock_ticks());
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }

        if let Some(text) = painted_text {
            let new_idx = if let Some(idx) = line_idx_snapshot {
                self.update_streaming_line(idx, &text);
                idx
            } else {
                self.push_line(format!("AI: {text}"));
                self.transcript.len().saturating_sub(1)
            };
            if let TurnPhase::Streaming {
                stream_line_idx, ..
            } = &mut self.phase
            {
                *stream_line_idx = Some(new_idx);
            }
            self.status_line = format!(
                "Streaming {} ({proto_label}, {} chunks)...",
                self.provider.label(),
                self.streamed_chunks
            );
        } else if dirty {
            self.status_line = format!(
                "Connected {} [{}] ({proto_label})...",
                self.provider.label(),
                self.model
            );
        }

        if finalize_ready {
            let TurnPhase::Streaming {
                acc,
                stream_line_idx,
                ..
            } = core::mem::replace(&mut self.phase, TurnPhase::Idle)
            else {
                unreachable!();
            };
            match acc.finalize() {
                Ok(parsed) => self.handle_completed_model_reply(
                    parsed,
                    acc.saw_sse,
                    stream_line_idx,
                    bus.clock_ticks(),
                ),
                Err(reason) => {
                    self.fail_explicit(format!("Model parse error: {reason}"), bus.clock_ticks());
                    EngineStepResult {
                        dirty: true,
                        wait_for_io: false,
                    }
                }
            }
        } else {
            EngineStepResult {
                dirty,
                wait_for_io: chunk_was_empty,
            }
        }
    }

    fn handle_completed_model_reply(
        &mut self,
        parsed: ProviderTurnReply,
        saw_sse: bool,
        stream_line_idx: Option<usize>,
        now_tick: u64,
    ) -> EngineStepResult {
        if !parsed.reply.is_empty() {
            if let Some(idx) = stream_line_idx {
                self.update_streaming_line(idx, &parsed.reply);
            } else {
                self.push_line(format!("AI: {}", parsed.reply));
            }
        }

        self.history.push(AgentMessage::Assistant {
            content: parsed.reply.clone(),
            tool_calls: parsed.tool_calls.clone(),
        });
        self.trim_history();

        if parsed.tool_calls.is_empty() {
            self.budget.pause(now_tick);
            self.status_line = if saw_sse {
                format!(
                    "Stream complete [{}] ({} chunks)",
                    self.provider.label(),
                    self.streamed_chunks
                )
            } else {
                format!("Reply complete [{}]", self.provider.label())
            };
            self.phase = TurnPhase::Completed;
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        }

        let count = parsed.tool_calls.len();
        self.status_line = format!("Running {count} tool call(s)...");
        self.phase = TurnPhase::ExecutingTools {
            queue: parsed.tool_calls.into(),
            results: Vec::with_capacity(count),
            saw_sse,
            any_canonical: false,
        };
        EngineStepResult {
            dirty: true,
            wait_for_io: false,
        }
    }

    fn step_executing_tool(&mut self, bus: &mut impl AssistantBus) -> EngineStepResult {
        let next_call = match &mut self.phase {
            TurnPhase::ExecutingTools { queue, .. } => queue.pop_front(),
            _ => None,
        };

        let Some(call) = next_call else {
            let TurnPhase::ExecutingTools {
                results,
                saw_sse,
                any_canonical,
                ..
            } = core::mem::replace(&mut self.phase, TurnPhase::Idle)
            else {
                unreachable!();
            };
            for msg in results {
                self.history.push(msg);
            }
            self.trim_history();
            if !saw_sse && !any_canonical {
                // Preserve deterministic single-turn completion for non-streaming legacy fixtures.
                self.budget.pause(bus.clock_ticks());
                self.phase = TurnPhase::Completed;
            } else {
                self.phase = TurnPhase::StartingRequest;
            }
            return EngineStepResult {
                dirty: true,
                wait_for_io: false,
            };
        };

        // 1. Canonical 20-tool catalog via `crates/agent-tools::execute_tool`.
        if find_tool(&call.name).is_some() {
            if let TurnPhase::ExecutingTools { any_canonical, .. } = &mut self.phase {
                *any_canonical = true;
            }
            return self.execute_canonical_tool(call, bus);
        }

        // 2. Legacy compatibility tools (e.g. M14 desktop fixture `vfs.write` / `ui.action`).
        match parse_named_tool(&call.name, &call.arguments) {
            Ok(ToolCall::VfsWrite { path, content }) => {
                let waiting = self.exec_transactional_write(&path, &content, bus);
                if waiting {
                    self.budget.pause(bus.clock_ticks());
                    self.phase = TurnPhase::WaitingApproval;
                } else {
                    self.record_tool_result_msg(
                        call.id,
                        call.name,
                        format!("vfs.write {path} applied"),
                        false,
                    );
                }
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
            Ok(legacy) => {
                let outcome = execute_os_tool(&legacy, &mut self.mission, bus);
                self.push_line(outcome.trace_line);
                self.status_line = outcome.status;
                if let Some(approval) = outcome.approval {
                    self.pending = Some(approval);
                    self.budget.pause(bus.clock_ticks());
                    self.phase = TurnPhase::WaitingApproval;
                } else {
                    let obs = if tool_returns_untrusted_data(&call.name) {
                        let path = call.arguments.get("path").and_then(JsonValue::as_str);
                        wrap_untrusted_data(&call.name, path, &outcome.observation)
                    } else {
                        outcome.observation
                    };
                    self.record_tool_result_msg(call.id, call.name, obs, !outcome.ok);
                }
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
            Err(err) => {
                let msg = format!("Unknown or invalid tool '{}': {err}", call.name);
                self.push_line(format!("[Tool] {msg}"));
                self.status_line = msg.clone();
                self.record_tool_result_msg(call.id, call.name, msg, true);
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
        }
    }

    fn execute_canonical_tool(
        &mut self,
        call: ModelToolCall,
        bus: &mut impl AssistantBus,
    ) -> EngineStepResult {
        // Direct live `fs_write` (outside a mission) takes an automatic pre-action snapshot.
        let mut pre_snap: Option<String> = None;
        if call.name == "fs_write"
            && call.arguments.get("mission_id").is_none()
            && let Some(path) = call.arguments.get("path").and_then(JsonValue::as_str)
        {
            self.snap_seq += 1;
            let snap_name = format!("ai-pre-{}", self.snap_seq);
            let snap_req = CallRequest {
                service: String::from("snap"),
                action: String::from("create"),
                resource: String::from("/work"),
                args: vec![(String::from("name"), Value::Str(snap_name.clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            if matches!(bus.call(&snap_req), Ok(r) if r.status.is_ok()) {
                self.push_line(format!("Snapshot created: {snap_name}"));
                pre_snap = Some(snap_name);
            } else {
                let _ = path;
            }
        }

        let exec_res = {
            let mut adapter = BusToolAdapter { bus };
            execute_tool(&mut adapter, &call.name, &call.arguments)
        };

        match exec_res {
            Ok(resp) => {
                self.sync_mission_from_tool_response(&call.name, &resp);
                if resp.status == Err(RBusError::ConfirmationRequired) {
                    let approval_id = resp
                        .payload
                        .get("approval_id")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let path = call
                        .arguments
                        .get("path")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let snap_tag = pre_snap
                        .as_deref()
                        .map(|s| format!(" (snap={s})"))
                        .unwrap_or_default();
                    let effect = if !path.is_empty() {
                        format!("{} {path}{snap_tag}", call.name)
                    } else {
                        call.name.clone()
                    };
                    self.push_line(format!("Approval #{approval_id} required for {effect}"));
                    self.status_line = format!("Waiting approval #{approval_id}{snap_tag}");
                    if call.name == "fs_write"
                        && let Some(content) =
                            call.arguments.get("content").and_then(JsonValue::as_str)
                    {
                        self.pending = Some(PendingApproval {
                            id: approval_id,
                            req: CallRequest {
                                service: String::from("vfs"),
                                action: String::from("write"),
                                resource: String::from(path),
                                args: vec![
                                    (String::from("path"), Value::Str(String::from(path))),
                                    (String::from("content"), Value::Str(String::from(content))),
                                ],
                                expected_version: None,
                                idempotency_key: Some(self.snap_seq),
                                confirmed: false,
                            },
                            effect,
                        });
                    }
                    self.budget.pause(bus.clock_ticks());
                    self.phase = TurnPhase::WaitingApproval;
                    return EngineStepResult {
                        dirty: true,
                        wait_for_io: false,
                    };
                }

                let raw_json = serialize_json(&value_to_json(&resp.payload));
                let is_err = resp.status.is_err();
                let formatted = if is_err {
                    let code = resp.status.err().map_or("error", RBusError::as_str);
                    format!("error({code}): {raw_json}")
                } else if tool_returns_untrusted_data(&call.name) {
                    let path_hint = call
                        .arguments
                        .get("path")
                        .and_then(JsonValue::as_str)
                        .or_else(|| resp.payload.get("path").and_then(Value::as_str));
                    wrap_untrusted_data(&call.name, path_hint, &raw_json)
                } else {
                    raw_json
                };

                let status_str = if is_err {
                    let code = resp.status.err().map_or("failed", RBusError::as_str);
                    format!("[Tool] {} -> err({code})", call.name)
                } else {
                    format!("[Tool] {} -> ok", call.name)
                };
                self.push_line(status_str.clone());
                self.status_line = status_str;
                self.record_tool_result_msg(call.id, call.name, formatted, is_err);
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
            Err(err) => {
                let msg = format!("{err}");
                self.push_line(format!("[Tool] {} failed: {msg}", call.name));
                self.status_line = format!("{} failed: {msg}", call.name);
                self.record_tool_result_msg(call.id, call.name, format!("error: {msg}"), true);
                EngineStepResult {
                    dirty: true,
                    wait_for_io: false,
                }
            }
        }
    }

    fn sync_mission_from_tool_response(&mut self, tool_name: &str, resp: &CallResponse) {
        if resp.status.is_err() {
            return;
        }
        if let Some(mid) = resp.payload.get("mission_id").and_then(Value::as_u64)
            && mid > 0
        {
            self.mission.mission_id = mid;
        }
        if let Some(used) = resp
            .payload
            .get("steps_used")
            .or_else(|| resp.payload.get("changes"))
            .and_then(Value::as_u64)
        {
            self.mission.steps_used = used;
        }
        if let Some(max) = resp.payload.get("max_steps").and_then(Value::as_u64)
            && max > 0
        {
            self.mission.max_steps = max;
        }
        if tool_name == "mission_abandon" {
            self.mission.mission_id = 0;
            self.mission.steps_used = 0;
        }
    }

    fn record_tool_result_msg(
        &mut self,
        tool_call_id: String,
        name: String,
        content: String,
        is_error: bool,
    ) {
        self.budget.record_text_bytes(content.len());
        if let TurnPhase::ExecutingTools { results, .. } = &mut self.phase {
            results.push(AgentMessage::ToolResult {
                tool_call_id,
                name,
                content,
                is_error,
            });
        }
    }

    pub(crate) fn exec_transactional_write(
        &mut self,
        path: &str,
        content: &str,
        bus: &mut impl AssistantBus,
    ) -> bool {
        self.snap_seq += 1;
        let snap_name = format!("ai-pre-{}", self.snap_seq);
        let snap_req = CallRequest {
            service: String::from("snap"),
            action: String::from("create"),
            resource: String::from("/work"),
            args: vec![(String::from("name"), Value::Str(snap_name.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if matches!(bus.call(&snap_req), Ok(resp) if resp.status.is_ok()) {
            self.push_line(format!("Snapshot created: {snap_name}"));
        } else {
            self.push_line(format!("Warning: snapshot {snap_name} skipped"));
        }

        let write_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("content"), Value::Str(String::from(content))),
            ],
            expected_version: None,
            idempotency_key: Some(self.snap_seq),
            confirmed: false,
        };

        match bus.call(&write_req) {
            Ok(resp) if resp.status.is_ok() => {
                self.approved_mutations += 1;
                self.push_line(format!("Applied vfs.write {path} (snap={snap_name})"));
                self.status_line = format!("Applied vfs.write {path} (snap={snap_name})");
                false
            }
            Ok(resp) if resp.status == Err(RBusError::ConfirmationRequired) => {
                let approval_id = resp
                    .payload
                    .get("approval_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                self.push_line(format!(
                    "Approval #{approval_id} required for vfs.write {path} (snap={snap_name})"
                ));
                self.status_line = format!("Waiting approval #{approval_id} (snap={snap_name})");
                self.pending = Some(PendingApproval {
                    id: approval_id,
                    req: write_req,
                    effect: format!("vfs.write {path} (snap={snap_name})"),
                });
                true
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.push_line(format!("Blocked vfs.write {path}: {err}"));
                self.status_line = format!("Write blocked: {err}");
                false
            }
            Err(err) => {
                self.status_line = format!("Write IPC error: {}", err.as_str());
                false
            }
        }
    }
}
