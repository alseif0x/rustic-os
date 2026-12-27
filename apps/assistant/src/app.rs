// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and semantic scene renderer for the graphical
//! Streaming Multi-Provider AI Copilot (`/bin/assistant.elf`, M62).
//!
//! Features:
//! - Live token-by-token HTTP/2 & chunked HTTP/1.1 SSE/NDJSON streaming over `net-srv`
//! - Multi-provider codecs: OpenAI, Anthropic, Gemini, and local Ollama (`https://` / `vsock://local`)
//! - Bounded multi-step OS semantic tool loop bound to M61 CoW Mission Sandboxes
//! - Strict `ADR-0002` `ConfirmationPolicy::Required` + pre-snapshot gate for direct live writes

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::SseDecoder;
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::ShellThemeSnapshot;
use rustic_ui::{Rect, WindowChrome};

use crate::client::{AssistantReply, EndpointSpec, ToolCall, parse_chat_response};
use crate::providers::{AgentMessage, LlmProvider, StreamTurnAccumulator, encode_provider_request};
use crate::render::{SceneSnapshot, render_copilot_scene, sync_copilot_theme, ui_req};
use crate::tools::{MissionContext, PendingApproval, execute_os_tool};

const DEFAULT_WIN_X: u64 = 64;
const DEFAULT_WIN_Y: u64 = 52;
const DEFAULT_WIN_W: u64 = 680;
const DEFAULT_WIN_H: u64 = 460;
const DEFAULT_MODEL: &str = "rustic-copilot";
const MAX_TRANSCRIPT_LINES: usize = 14;
const MAX_AGENT_TURNS: usize = 4;
const MAX_STREAM_POLLS: usize = 200;

pub const NODE_PROMPT_INPUT: u64 = 1;
pub const NODE_ASK: u64 = 2;
pub const NODE_APPLY_APPROVED: u64 = 3;
pub const NODE_INSPECT_UI: u64 = 4;
pub const NODE_STATUS: u64 = 5;
pub const NODE_PROV_OPENAI: u64 = 6;
pub const NODE_PROV_ANTHROPIC: u64 = 7;
pub const NODE_PROV_GEMINI: u64 = 8;
pub const NODE_PROV_OLLAMA: u64 = 9;
pub const NODE_MISSION_BADGE: u64 = 10;
pub const NODE_CLEAR: u64 = 11;

/// Abstract `RBus` backend consumed by [`execute`].
pub trait AssistantBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Invocation parameters for `/bin/assistant.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantConfig {
    pub endpoint: EndpointSpec,
    pub provider: LlmProvider,
    pub ip: Option<String>,
    pub model: String,
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl AssistantConfig {
    /// Parses space-separated `key=value` tokens (`url=https://... [provider=...] [ip=...] [model=...]`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut endpoint = EndpointSpec {
            host: String::from("fixture.rustic.test"),
            port: 443,
            path: String::from("/v1/chat/completions"),
            use_vsock: false,
        };
        let mut explicit_provider: Option<LlmProvider> = None;
        let mut ip: Option<String> = None;
        let mut model = String::from(DEFAULT_MODEL);
        let mut win_x = DEFAULT_WIN_X;
        let mut win_y = DEFAULT_WIN_Y;
        let mut win_w = DEFAULT_WIN_W;
        let mut win_h = DEFAULT_WIN_H;
        let mut max_events = 0usize;

        for tok in raw.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                return Err("malformed_arg");
            };
            match k {
                "url" => endpoint = EndpointSpec::parse_https_url(v)?,
                "provider" => {
                    explicit_provider = Some(LlmProvider::parse(v).ok_or("invalid_provider")?);
                }
                "ip" => ip = Some(String::from(v)),
                "model" => model = String::from(v),
                "win_x" => win_x = v.parse().map_err(|_| "invalid_win_x")?,
                "win_y" => win_y = v.parse().map_err(|_| "invalid_win_y")?,
                "win_w" => win_w = v.parse().map_err(|_| "invalid_win_w")?,
                "win_h" => win_h = v.parse().map_err(|_| "invalid_win_h")?,
                "max_events" => max_events = v.parse().map_err(|_| "invalid_max_events")?,
                _ => return Err("unknown_arg"),
            }
        }
        let provider = explicit_provider.unwrap_or_else(|| LlmProvider::detect(&endpoint));
        Ok(Self {
            endpoint,
            provider,
            ip,
            model,
            win_x,
            win_y,
            win_w,
            win_h,
            max_events,
        })
    }
}

/// Summary emitted when `/bin/assistant.elf` exits cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantReport {
    pub window_id: u64,
    pub prompts_sent: usize,
    pub approved_mutations: usize,
    pub events_handled: usize,
}

impl AssistantReport {
    pub fn format_line(&self) -> String {
        format!(
            "ASSISTANT ok window_id={} prompts={} mutations={} events={}\r\n",
            self.window_id, self.prompts_sent, self.approved_mutations, self.events_handled
        )
    }
}

/// Failure report emitted when `/bin/assistant.elf` cannot start or loses IPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl AssistantFailure {
    pub fn format_line(&self) -> String {
        format!(
            "ASSISTANT err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

struct AssistantState {
    client_w: u32,
    client_h: u32,
    provider: LlmProvider,
    model: String,
    prompt: String,
    transcript: Vec<String>,
    scroll_offset: usize,
    history: Vec<AgentMessage>,
    mission: MissionContext,
    status_line: String,
    snap_seq: u64,
    pending: Option<PendingApproval>,
    prompts_sent: usize,
    approved_mutations: usize,
    streamed_chunks: usize,
    theme: ShellThemeSnapshot,
}

impl AssistantState {
    fn new(client_w: u32, client_h: u32, config: &AssistantConfig) -> Self {
        let intro = if config.endpoint.use_vsock {
            String::from("Connected via zero-TCP vsock://local LLM bridge (Ollama)")
        } else {
            format!(
                "Connected [{}] https://{}:{}{}",
                config.provider.label(),
                config.endpoint.host,
                config.endpoint.port,
                config.endpoint.path
            )
        };
        Self {
            client_w,
            client_h,
            provider: config.provider,
            model: config.model.clone(),
            prompt: String::from("Update /work/welcome.txt with M14 AI note"),
            transcript: vec![
                intro,
                String::from("SSE Copilot: edits stage in CoW Missions or Agent Guard."),
            ],
            scroll_offset: 0,
            history: Vec::new(),
            mission: MissionContext::default(),
            status_line: format!(
                "Ready [{}] — type prompt and click Send",
                config.provider.label()
            ),
            snap_seq: 0,
            pending: None,
            prompts_sent: 0,
            approved_mutations: 0,
            streamed_chunks: 0,
            theme: ShellThemeSnapshot::default(),
        }
    }

    fn push_line(&mut self, line: String) {
        if self.transcript.len() >= MAX_TRANSCRIPT_LINES {
            self.transcript.remove(0);
        }
        self.transcript.push(line);
        self.scroll_offset = 0;
    }

    fn clear_chat(&mut self) {
        self.transcript.clear();
        self.history.clear();
        self.scroll_offset = 0;
        self.status_line = format!("Conversation cleared [{}]", self.provider.label());
    }

    fn update_streaming_line(&mut self, line_idx: Option<&mut usize>, text: &str) {
        let formatted = format!("AI: {text}");
        if let Some(idx) = line_idx
            && *idx < self.transcript.len()
        {
            self.transcript[*idx] = formatted;
            return;
        }
        self.push_line(formatted);
    }

    fn lookup_api_key(&self, bus: &mut impl AssistantBus) -> Option<String> {
        let req = CallRequest {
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
        let resp = bus.call(&req).ok()?;
        if resp.status.is_err() {
            return None;
        }
        resp.payload
            .get("value")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
    }

    fn inspect_desktop_ui(&mut self, bus: &mut impl AssistantBus) {
        let out = execute_os_tool(&ToolCall::UiWindows, &mut self.mission, bus);
        self.push_line(out.trace_line);
        self.status_line = out.status;
    }

    fn ask_llm(&mut self, window_id: u64, config: &AssistantConfig, bus: &mut impl AssistantBus) {
        let prompt = self.prompt.trim();
        if prompt.is_empty() {
            self.status_line = String::from("Enter a prompt first");
            return;
        }
        self.prompts_sent += 1;
        let prompt_owned = String::from(prompt);
        self.push_line(format!("You: {prompt_owned}"));
        self.history.push(AgentMessage {
            role: "user",
            content: prompt_owned.clone(),
        });
        while self.history.len() > 10 {
            self.history.remove(0);
        }

        let api_key = self.lookup_api_key(bus);

        for turn in 0..MAX_AGENT_TURNS {
            let ctx_summary = format!(
                "workspace=/work provider={} mission_id={} turn={}/{}",
                self.provider.as_str(),
                self.mission.mission_id,
                turn + 1,
                MAX_AGENT_TURNS
            );
            let body = encode_provider_request(
                self.provider,
                &config.model,
                &self.history,
                &ctx_summary,
                true,
            );
            let headers = self.provider.build_headers(api_key.as_deref());

            let (parsed, was_sse) =
                match self.call_provider_turn(window_id, config, &body, &headers, bus) {
                    Ok(v) => v,
                    Err(msg) => {
                        if !msg.starts_with("LLM parse error:")
                            && self.try_offline_q8_fallback(&prompt_owned, &ctx_summary, bus)
                        {
                            return;
                        }
                        self.status_line = msg;
                        return;
                    }
                };

            if !parsed.reply.is_empty() {
                self.history.push(AgentMessage {
                    role: "assistant",
                    content: parsed.reply.clone(),
                });
            }

            let Some(tool) = parsed.tool else {
                self.status_line = if was_sse {
                    format!(
                        "Stream complete [{}] ({} chunks)",
                        self.provider.label(),
                        self.streamed_chunks
                    )
                } else {
                    String::from("AI reply complete (no tool call)")
                };
                return;
            };

            if let ToolCall::VfsWrite { path, content } = tool {
                self.exec_transactional_write(&path, &content, bus);
                return;
            }

            let outcome = execute_os_tool(&tool, &mut self.mission, bus);
            self.push_line(outcome.trace_line);
            self.status_line = outcome.status;
            let _ = push_scene(window_id, self, bus);
            if outcome.approval.is_some() {
                self.pending = outcome.approval;
                return;
            }

            if !was_sse {
                // Preserve deterministic single-turn behavior for non-streaming fixtures.
                return;
            }

            self.history.push(AgentMessage {
                role: "user",
                content: format!("[tool_result] {}", outcome.observation),
            });
        }
        self.status_line = format!(
            "Agent loop finished ({MAX_AGENT_TURNS} turns, mission #{})",
            self.mission.mission_id
        );
    }

    fn try_offline_q8_fallback(
        &mut self,
        prompt: &str,
        context: &str,
        bus: &mut impl AssistantBus,
    ) -> bool {
        let req = CallRequest {
            service: String::from("ai"),
            action: String::from("infer"),
            resource: String::from("service:ai"),
            args: vec![
                (String::from("prompt"), Value::Str(String::from(prompt))),
                (String::from("context"), Value::Str(String::from(context))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return false;
        };
        if resp.status.is_err() {
            return false;
        }
        let reply = resp
            .payload
            .get("reply")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if reply.is_empty() {
            return false;
        }
        let intent = resp
            .payload
            .get("intent")
            .and_then(Value::as_str)
            .unwrap_or("general_help");
        let conf = resp
            .payload
            .get("confidence_pct")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.push_line(format!("AI [Q8]: {reply}"));
        self.history.push(AgentMessage {
            role: "assistant",
            content: String::from(reply),
        });
        self.status_line = format!("[Offline Q8] intent={intent} conf={conf}%");
        true
    }

    fn call_provider_turn(
        &mut self,
        window_id: u64,
        config: &AssistantConfig,
        body: &str,
        headers: &str,
        bus: &mut impl AssistantBus,
    ) -> Result<(AssistantReply, bool), String> {
        if config.endpoint.use_vsock {
            return self.call_vsock_once(body, bus).map(|r| (r, false));
        }

        // 1. Try true incremental streaming (`net.https_stream_start` + `net.https_stream_poll`).
        let mut start_args = vec![
            (
                String::from("host"),
                Value::Str(config.endpoint.host.clone()),
            ),
            (
                String::from("port"),
                Value::U64(u64::from(config.endpoint.port)),
            ),
            (
                String::from("path"),
                Value::Str(config.endpoint.path.clone()),
            ),
            (String::from("headers"), Value::Str(String::from(headers))),
            (String::from("body"), Value::Str(String::from(body))),
        ];
        if let Some(ref ip) = config.ip {
            start_args.push((String::from("ip"), Value::Str(ip.clone())));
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
                    .unwrap_or(0);
                let stream_id = resp
                    .payload
                    .get("stream_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let proto = resp
                    .payload
                    .get("proto")
                    .and_then(Value::as_str)
                    .unwrap_or("https");
                if status_code != 200 || stream_id == 0 {
                    return Err(format!("LLM HTTP status {status_code}"));
                }

                let mut sse = SseDecoder::new();
                let mut acc = StreamTurnAccumulator::new(self.provider);
                let mut stream_line_idx: Option<usize> = None;

                for _ in 0..MAX_STREAM_POLLS {
                    let poll_req = CallRequest {
                        service: String::from("net"),
                        action: String::from("https_stream_poll"),
                        resource: String::from("service:net"),
                        args: vec![(String::from("stream_id"), Value::U64(stream_id))],
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    };
                    let poll_resp = bus
                        .call(&poll_req)
                        .map_err(|e| format!("Stream poll error: {}", e.as_str()))?;
                    if let Err(err) = poll_resp.status {
                        let detail = poll_resp
                            .payload
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or_else(|| err.as_str());
                        return Err(format!("Stream error: {detail}"));
                    }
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

                    if !chunk.is_empty() {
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
                                if stream_line_idx.is_none() {
                                    self.push_line(format!("AI: {}", acc.text));
                                    stream_line_idx = Some(self.transcript.len() - 1);
                                } else {
                                    self.update_streaming_line(stream_line_idx.as_mut(), &acc.text);
                                }
                                self.status_line = format!(
                                    "Streaming {} ({proto}, {} chunks)...",
                                    self.provider.label(),
                                    self.streamed_chunks
                                );
                                let _ = push_scene(window_id, self, bus);
                            }
                        }
                    }

                    if done || sse.is_done() {
                        for ev in sse.finish() {
                            if acc.push_event(&ev).is_some() {
                                self.streamed_chunks += 1;
                            }
                        }
                        break;
                    }
                    if chunk.is_empty() {
                        bus.sleep_briefly();
                    }
                }

                let parsed = acc
                    .finalize()
                    .map_err(|r| format!("LLM parse error: {r}"))?;
                if !parsed.reply.is_empty() {
                    if stream_line_idx.is_some() {
                        self.update_streaming_line(stream_line_idx.as_mut(), &parsed.reply);
                    } else {
                        self.push_line(format!("AI: {}", parsed.reply));
                    }
                }
                Ok((parsed, acc.saw_sse))
            }
            // Seamless fallback to classic `net.https_post` when running on a mock bus without streaming.
            Err(RBusError::NotFound | RBusError::Unsupported) => {
                self.call_https_post_fallback(config, body, bus)
            }
            Ok(resp)
                if matches!(
                    resp.status,
                    Err(RBusError::NotFound | RBusError::Unsupported)
                ) =>
            {
                self.call_https_post_fallback(config, body, bus)
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(RBusError::Io);
                let detail = resp
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| err.as_str());
                Err(format!("LLM denied/failed: {detail}"))
            }
            Err(err) => Err(format!("LLM call error: {}", err.as_str())),
        }
    }

    fn call_vsock_once(
        &mut self,
        body: &str,
        bus: &mut impl AssistantBus,
    ) -> Result<AssistantReply, String> {
        let req = CallRequest {
            service: String::from("llm"),
            action: String::from("complete"),
            resource: String::from("service:llm"),
            args: vec![(String::from("body"), Value::Str(String::from(body)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = bus
            .call(&req)
            .map_err(|e| format!("LLM call error: {}", e.as_str()))?;
        if let Err(err) = resp.status {
            return Err(format!("LLM denied/failed: {}", err.as_str()));
        }
        let status_code = resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if status_code != 200 {
            return Err(format!("LLM HTTP status {status_code}"));
        }
        let resp_body = resp
            .payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("");
        let parsed = parse_chat_response(resp_body).map_err(|r| format!("LLM parse error: {r}"))?;
        if !parsed.reply.is_empty() {
            self.push_line(format!("AI: {}", parsed.reply));
        }
        Ok(parsed)
    }

    fn call_https_post_fallback(
        &mut self,
        config: &AssistantConfig,
        body: &str,
        bus: &mut impl AssistantBus,
    ) -> Result<(AssistantReply, bool), String> {
        let mut args = vec![
            (
                String::from("host"),
                Value::Str(config.endpoint.host.clone()),
            ),
            (
                String::from("port"),
                Value::U64(u64::from(config.endpoint.port)),
            ),
            (
                String::from("path"),
                Value::Str(config.endpoint.path.clone()),
            ),
            (String::from("body"), Value::Str(String::from(body))),
        ];
        if let Some(ref ip) = config.ip {
            args.push((String::from("ip"), Value::Str(ip.clone())));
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
        let resp = bus
            .call(&req)
            .map_err(|e| format!("LLM call error: {}", e.as_str()))?;
        if let Err(err) = resp.status {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| err.as_str());
            return Err(format!("LLM denied/failed: {detail}"));
        }
        let status_code = resp
            .payload
            .get("status")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if status_code != 200 {
            return Err(format!("LLM HTTP status {status_code}"));
        }
        let resp_body = resp
            .payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("");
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
        let parsed = acc
            .finalize()
            .map_err(|r| format!("LLM parse error: {r}"))?;
        if !parsed.reply.is_empty() {
            self.push_line(format!("AI: {}", parsed.reply));
        }
        Ok((parsed, acc.saw_sse))
    }

    fn exec_transactional_write(&mut self, path: &str, content: &str, bus: &mut impl AssistantBus) {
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
        let snap_ok = matches!(bus.call(&snap_req), Ok(resp) if resp.status.is_ok());
        if snap_ok {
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
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.push_line(format!("Blocked vfs.write {path}: {err}"));
                self.status_line = format!("Write blocked: {err}");
            }
            Err(err) => {
                self.status_line = format!("Write IPC error: {}", err.as_str());
            }
        }
    }

    fn apply_approved(&mut self, bus: &mut impl AssistantBus) {
        let Some(pending) = self.pending.clone() else {
            self.status_line = String::from("No pending approved action");
            return;
        };
        match bus.call(&pending.req) {
            Ok(resp) if resp.status.is_ok() => {
                self.pending = None;
                self.approved_mutations += 1;
                self.push_line(format!("Approved #{}: {}", pending.id, pending.effect));
                self.status_line = format!("Applied {}", pending.effect);
            }
            Ok(resp) if resp.status == Err(RBusError::ConfirmationRequired) => {
                self.status_line = format!("Still waiting approval #{} in Agent Guard", pending.id);
            }
            Ok(resp) => {
                let err = resp.status.err().map_or("denied", RBusError::as_str);
                self.pending = None;
                self.push_line(format!("Action #{} rejected: {err}", pending.id));
                self.status_line = format!("Action rejected: {err}");
            }
            Err(err) => {
                self.status_line = format!("Apply IPC error: {}", err.as_str());
            }
        }
    }

    fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let badge = self.mission.badge_text();
        render_copilot_scene(&SceneSnapshot {
            client_w: self.client_w,
            client_h: self.client_h,
            provider: self.provider,
            model: &self.model,
            prompt: &self.prompt,
            transcript: &self.transcript,
            scroll_offset: self.scroll_offset,
            mission_id: self.mission.mission_id,
            mission_badge: &badge,
            status_line: &self.status_line,
            theme: &self.theme,
        })
    }
}

/// Runs the RusticOS Copilot GUI event loop over `bus`.
pub fn execute(
    config: &AssistantConfig,
    bus: &mut impl AssistantBus,
) -> Result<AssistantReport, AssistantFailure> {
    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client = WindowChrome::client_rect(win_rect);

    let open_req = ui_req(
        "open",
        vec![
            (
                String::from("title"),
                Value::Str(String::from("RusticOS Copilot")),
            ),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
    );
    let open_resp = bus.call(&open_req).map_err(|e| AssistantFailure {
        stage: "ui_open",
        reason: String::from(e.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = open_resp.status {
        return Err(AssistantFailure {
            stage: "ui_open",
            reason: String::from(err.as_str()),
            exit_code: 2,
        });
    }
    let window_id = open_resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| AssistantFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })?;

    let mut state = AssistantState::new(client.w.max(280), client.h.max(220), config);
    sync_copilot_theme(bus, &mut state.theme);
    push_scene(window_id, &state, bus)?;

    let mut events_handled = 0usize;
    let mut idle_polls = 0u32;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_window(window_id, bus);
            break;
        }
        let poll_req = ui_req(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let Ok(poll_resp) = bus.call(&poll_req) else {
            break;
        };
        if poll_resp.status.is_err() {
            close_window(window_id, bus);
            break;
        }
        let has_event = poll_resp
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            idle_polls = idle_polls.saturating_add(1);
            if idle_polls >= 24 {
                idle_polls = 0;
                if sync_copilot_theme(bus, &mut state.theme) {
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            bus.sleep_briefly();
            continue;
        }
        idle_polls = 0;

        events_handled += 1;
        let node_id = poll_resp
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let action = poll_resp
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let arg = poll_resp
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");

        match action {
            "close" => {
                close_window(window_id, bus);
                break;
            }
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.max(280);
                    state.client_h = nh.max(220);
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "scroll" => {
                if let Ok(delta) = arg.trim().parse::<i32>() {
                    let max_off = state.transcript.len().saturating_sub(1);
                    let prev = state.scroll_offset;
                    if delta > 0 {
                        state.scroll_offset = state.scroll_offset.saturating_add(1).min(max_off);
                    } else if delta < 0 {
                        state.scroll_offset = state.scroll_offset.saturating_sub(1);
                    }
                    if state.scroll_offset != prev {
                        let _ = push_scene(window_id, &state, bus);
                    }
                }
            }
            "set_value" if node_id == NODE_PROMPT_INPUT => {
                state.prompt = String::from(arg);
                let _ = push_scene(window_id, &state, bus);
            }
            "submit" if node_id == NODE_PROMPT_INPUT => {
                if !arg.is_empty() {
                    state.prompt = String::from(arg);
                }
                state.ask_llm(window_id, config, bus);
                let _ = push_scene(window_id, &state, bus);
            }
            "click" => {
                match node_id {
                    NODE_ASK => state.ask_llm(window_id, config, bus),
                    NODE_APPLY_APPROVED => state.apply_approved(bus),
                    NODE_INSPECT_UI => state.inspect_desktop_ui(bus),
                    NODE_PROV_OPENAI => {
                        state.provider = LlmProvider::OpenAi;
                        state.status_line = String::from("Provider switched: OpenAI SSE");
                    }
                    NODE_PROV_ANTHROPIC => {
                        state.provider = LlmProvider::Anthropic;
                        state.status_line = String::from("Provider switched: Anthropic SSE");
                    }
                    NODE_PROV_GEMINI => {
                        state.provider = LlmProvider::Gemini;
                        state.status_line = String::from("Provider switched: Gemini SSE");
                    }
                    NODE_PROV_OLLAMA => {
                        state.provider = LlmProvider::Ollama;
                        state.status_line = String::from("Provider switched: Ollama NDJSON");
                    }
                    NODE_CLEAR => state.clear_chat(),
                    _ => {}
                }
                let _ = push_scene(window_id, &state, bus);
            }
            _ => {}
        }
    }

    Ok(AssistantReport {
        window_id,
        prompts_sent: state.prompts_sent,
        approved_mutations: state.approved_mutations,
        events_handled,
    })
}

fn push_scene(
    window_id: u64,
    state: &AssistantState,
    bus: &mut impl AssistantBus,
) -> Result<(), AssistantFailure> {
    let (nodes, cmds) = state.render_scene();
    let req = ui_req(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|e| AssistantFailure {
        stage: "ui_scene",
        reason: String::from(e.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        return Err(AssistantFailure {
            stage: "ui_scene",
            reason: String::from(err.as_str()),
            exit_code: 3,
        });
    }
    Ok(())
}

fn close_window(window_id: u64, bus: &mut impl AssistantBus) {
    let _ = bus.call(&ui_req(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockAssistantBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        approved: bool,
        snapshots: Vec<String>,
        writes: Vec<(String, String)>,
        stream_turns: VecDeque<Vec<&'static str>>,
        active_chunks: VecDeque<&'static str>,
        staged_paths: Vec<String>,
        scene_updates: usize,
        network_offline: bool,
        ai_infer_prompts: Vec<String>,
        last_scene_texts: Vec<String>,
        ui_actions: usize,
    }

    impl MockAssistantBus {
        fn new(events: impl Into<VecDeque<(u64, &'static str, &'static str)>>) -> Self {
            Self {
                events: events.into(),
                approved: false,
                snapshots: Vec::new(),
                writes: Vec::new(),
                stream_turns: VecDeque::new(),
                active_chunks: VecDeque::new(),
                staged_paths: Vec::new(),
                scene_updates: 0,
                network_offline: false,
                ai_infer_prompts: Vec::new(),
                last_scene_texts: Vec::new(),
                ui_actions: 0,
            }
        }
    }

    impl AssistantBus for MockAssistantBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(11))]),
                    audit_seq: 1,
                }),
                ("ui", "set_scene") => {
                    self.scene_updates += 1;
                    self.last_scene_texts.clear();
                    if let Some(nodes) = req.arg("nodes").and_then(Value::as_list) {
                        for n in nodes {
                            if let Some(t) = n.get("text").and_then(Value::as_str) {
                                self.last_scene_texts.push(String::from(t));
                            }
                        }
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 2,
                    })
                }
                ("ui", "close") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 2,
                }),
                ("ui", "windows") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("windows"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(11)),
                            (
                                String::from("title"),
                                Value::Str(String::from("RusticOS Copilot")),
                            ),
                        ])]),
                    )]),
                    audit_seq: 2,
                }),
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.pop_front() {
                        if node_id == NODE_APPLY_APPROVED {
                            self.approved = true;
                        }
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(node_id)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            audit_seq: 3,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 3,
                        })
                    }
                }
                ("net", "https_stream_start") => {
                    let Some(chunks) = self.stream_turns.pop_front() else {
                        return Err(RBusError::Unsupported);
                    };
                    self.active_chunks = chunks.into();
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(200)),
                            (String::from("stream_id"), Value::U64(1)),
                            (String::from("proto"), Value::Str(String::from("h2"))),
                        ]),
                        audit_seq: 4,
                    })
                }
                ("net", "https_stream_poll") => {
                    let chunk = self.active_chunks.pop_front().unwrap_or("");
                    let done = self.active_chunks.is_empty();
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("chunk"), Value::Str(String::from(chunk))),
                            (String::from("done"), Value::Bool(done)),
                        ]),
                        audit_seq: 4,
                    })
                }
                ("net", "https_post") => {
                    if self.network_offline {
                        return Err(RBusError::Unsupported);
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("status"), Value::U64(200)),
                            (
                                String::from("body"),
                                Value::Str(String::from(
                                    r#"{"choices":[{"message":{"content":"Writing note.","tool_calls":[{"function":{"name":"vfs.write","arguments":"{\"path\":\"/work/welcome.txt\",\"content\":\"AI Approved Update\\n\"}"}}]}}]}"#,
                                )),
                            ),
                        ]),
                        audit_seq: 4,
                    })
                }
                ("ai", "infer") => {
                    let prompt = req.arg("prompt").and_then(Value::as_str).unwrap_or("");
                    self.ai_infer_prompts.push(String::from(prompt));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (
                                String::from("intent"),
                                Value::Str(String::from("system_diag")),
                            ),
                            (String::from("confidence_pct"), Value::U64(92)),
                            (
                                String::from("reply"),
                                Value::Str(String::from("Offline Q8 telemetry guidance ready.")),
                            ),
                        ]),
                        audit_seq: 4,
                    })
                }
                ("ui", "action") => {
                    assert!(!req.confirmed, "Copilot must never self-confirm UI actions");
                    self.ui_actions += usize::from(self.approved);
                    Ok(CallResponse {
                        status: if self.approved {
                            Ok(())
                        } else {
                            Err(RBusError::ConfirmationRequired)
                        },
                        new_version: None,
                        payload: Value::Map(vec![(String::from("approval_id"), Value::U64(3))]),
                        audit_seq: 6,
                    })
                }
                ("sys", "power_info") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ac_online"), Value::Bool(true)),
                        (String::from("battery_pct"), Value::U64(100)),
                        (String::from("temp_deci_c"), Value::U64(380)),
                        (
                            String::from("nic_driver"),
                            Value::Str(String::from("virtio-net")),
                        ),
                    ]),
                    audit_seq: 5,
                }),
                ("mission", "create") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(1)),
                        (String::from("max_steps"), Value::U64(16)),
                    ]),
                    audit_seq: 5,
                }),
                ("mission", "step") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    self.staged_paths.push(String::from(path));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("steps_used"), Value::U64(1)),
                            (String::from("max_steps"), Value::U64(16)),
                        ]),
                        audit_seq: 5,
                    })
                }
                ("snap", "create") => {
                    let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                    self.snapshots.push(String::from(name));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 5,
                    })
                }
                ("vfs", "write") => {
                    assert!(!req.confirmed, "Copilot must never self-confirm writes");
                    if !self.approved {
                        Ok(CallResponse {
                            status: Err(RBusError::ConfirmationRequired),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("approval_id"), Value::U64(1)),
                                (String::from("state"), Value::Str(String::from("pending"))),
                            ]),
                            audit_seq: 6,
                        })
                    } else {
                        let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                        let content = req.arg("content").and_then(Value::as_str).unwrap_or("");
                        self.writes
                            .push((String::from(path), String::from(content)));
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: Some(2),
                            payload: Value::Null,
                            audit_seq: 7,
                        })
                    }
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn copilot_takes_pre_snapshot_waits_for_guard_approval_and_applies_write() {
        let mut bus = MockAssistantBus::new([
            (NODE_INSPECT_UI, "click", ""),
            (NODE_ASK, "click", ""),
            (NODE_APPLY_APPROVED, "click", ""),
            (0, "close", ""),
        ]);
        let cfg = AssistantConfig::parse(
            "url=https://fixture.rustic.test:8443/v1/chat/completions ip=10.0.2.2",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.window_id, 11);
        assert_eq!(report.prompts_sent, 1);
        assert_eq!(report.approved_mutations, 1);
        assert_eq!(bus.snapshots, vec![String::from("ai-pre-1")]);
        assert_eq!(
            bus.writes,
            vec![(
                String::from("/work/welcome.txt"),
                String::from("AI Approved Update\n"),
            )]
        );
    }

    #[test]
    fn streaming_copilot_executes_multi_step_os_tool_loop_into_cow_mission() {
        let mut bus = MockAssistantBus::new([
            (NODE_PROV_OPENAI, "click", ""),
            (NODE_ASK, "click", ""),
            (0, "close", ""),
        ]);
        bus.stream_turns.push_back(vec![
            "data: {\"choices\":[{\"delta\":{\"content\":\"Checking \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"power\",\"tool_calls\":[{\"function\":{\"name\":\"sys.power_info\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: [DONE]\n\n",
        ]);
        bus.stream_turns.push_back(vec![
            "data: {\"choices\":[{\"delta\":{\"content\":\"Staging report\",\"tool_calls\":[{\"function\":{\"name\":\"mission.step\",\"arguments\":\"{\\\"path\\\":\\\"/work/power_report.md\\\",\\\"content\\\":\\\"AC 100% 38.0C\\\"}\"}}]}}]}\n\n",
            "data: [DONE]\n\n",
        ]);
        bus.stream_turns.push_back(vec![
            "data: {\"choices\":[{\"delta\":{\"content\":\"Done! \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Review in Agent Guard.\"}}]}\n\n",
            "data: [DONE]\n\n",
        ]);
        let cfg = AssistantConfig::parse(
            "url=https://fixture.rustic.test:8443/v1/chat/completions ip=10.0.2.2",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.prompts_sent, 1);
        assert_eq!(
            bus.staged_paths,
            vec![String::from("/work/power_report.md")]
        );
        assert!(
            bus.scene_updates >= 6,
            "expected progressive streaming scene updates"
        );
    }

    #[test]
    fn action_in_another_window_waits_for_approval_and_is_applied_once() {
        let mut bus = MockAssistantBus::new([
            (NODE_PROV_OPENAI, "click", ""),
            (NODE_ASK, "click", ""),
            (NODE_APPLY_APPROVED, "click", ""),
            (0, "close", ""),
        ]);
        bus.stream_turns.push_back(vec![
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"ui.action\",\"arguments\":\"{\\\"window_id\\\":5,\\\"node_id\\\":12,\\\"action\\\":\\\"click\\\"}\"}}]}}]}\n\n",
            "data: [DONE]\n\n",
        ]);
        let cfg = AssistantConfig::parse(
            "url=https://fixture.rustic.test:8443/v1/chat/completions ip=10.0.2.2",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(bus.ui_actions, 1);
        assert_eq!(report.approved_mutations, 1);
        assert!(
            bus.last_scene_texts
                .iter()
                .any(|t| t.contains("Applied ui.action click on win=5#12")),
            "{:?}",
            bus.last_scene_texts
        );
    }

    #[test]
    fn offline_fallback_invokes_local_q8_ai_when_network_unsupported() {
        let mut bus = MockAssistantBus::new([
            (NODE_PROMPT_INPUT, "set_value", "check cpu telemetry"),
            (NODE_ASK, "click", ""),
            (0, "close", ""),
        ]);
        bus.network_offline = true;
        let cfg = AssistantConfig::parse(
            "url=https://fixture.rustic.test:8443/v1/chat/completions ip=10.0.2.2",
        )
        .unwrap();
        let report = execute(&cfg, &mut bus).unwrap();
        assert_eq!(report.prompts_sent, 1);
        assert_eq!(
            bus.ai_infer_prompts,
            vec![String::from("check cpu telemetry")]
        );
        assert!(
            bus.last_scene_texts
                .iter()
                .any(|t| t.contains("AI [Q8]: Offline Q8 telemetry guidance ready.")),
            "expected offline Q8 reply in transcript: {:?}",
            bus.last_scene_texts
        );
        assert!(
            bus.last_scene_texts
                .iter()
                .any(|t| t.contains("[Offline Q8]")),
            "expected [Offline Q8] badge in status bar: {:?}",
            bus.last_scene_texts
        );
    }
}
