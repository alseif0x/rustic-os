// SPDX-License-Identifier: Apache-2.0
//! Multi-provider streaming LLM codecs (OpenAI, Anthropic, Gemini, Ollama) for
//! RusticOS Copilot (`/bin/assistant.elf`).
//!
//! Encodes native multi-turn tool-loop payloads with real JSON Schema tool catalogs
//! from `crates/agent-tools`, supports multiple tool calls per turn, builds
//! host-matched provider headers, and incrementally parses WHATWG SSE
//! (`text/event-stream`) and Ollama NDJSON deltas.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent_tools::{
    ToolSpec, tools_to_anthropic_json, tools_to_gemini_json, tools_to_openai_json,
};
use rustic_net::SseEvent;
use rustic_rbus::{JsonValue, parse_json, serialize_json};

use crate::client::EndpointSpec;

const MAX_RAW_FALLBACK_BYTES: usize = 131_072;

/// Supported LLM provider wire dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LlmProvider {
    OpenAi,
    Anthropic,
    Gemini,
    Ollama,
}

impl LlmProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::Gemini => "Gemini",
            Self::Ollama => "Ollama",
        }
    }

    pub const fn keyring_key(self) -> &'static str {
        match self {
            Self::OpenAi => "openai_api_key",
            Self::Anthropic => "anthropic_api_key",
            Self::Gemini => "gemini_api_key",
            Self::Ollama => "ollama_api_key",
        }
    }

    /// Sensible per-provider default model identifier (never a nonexistent placeholder).
    pub const fn default_model(self) -> &'static str {
        match self {
            Self::OpenAi => "gpt-4o-mini",
            Self::Anthropic => "claude-sonnet-4-5",
            Self::Gemini => "gemini-2.5-flash",
            Self::Ollama => "llama3.2",
        }
    }

    /// Canonical API hostnames allowed to receive this provider's credentials.
    pub const fn canonical_hosts(self) -> &'static [&'static str] {
        match self {
            Self::OpenAi => &["api.openai.com"],
            Self::Anthropic => &["api.anthropic.com"],
            Self::Gemini => &["generativelanguage.googleapis.com"],
            Self::Ollama => &["localhost", "127.0.0.1", "local"],
        }
    }

    /// Returns `true` iff `host` strictly matches one of this provider's canonical API hosts.
    pub fn matches_canonical_host(self, host: &str) -> bool {
        let trimmed = host.trim();
        self.canonical_hosts()
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(trimmed))
    }

    /// Returns `true` iff `cred_name` (either `"app/key"` or bare `"key"`) belongs to `self`.
    pub fn matches_credential_name(self, cred_name: &str) -> bool {
        let key = cred_name
            .trim()
            .rsplit_once('/')
            .map_or(cred_name.trim(), |(_, k)| k);
        match self {
            Self::OpenAi => {
                key.eq_ignore_ascii_case("openai_api_key") || key.eq_ignore_ascii_case("openai")
            }
            Self::Anthropic => {
                key.eq_ignore_ascii_case("anthropic_api_key")
                    || key.eq_ignore_ascii_case("anthropic")
                    || key.eq_ignore_ascii_case("claude")
            }
            Self::Gemini => {
                key.eq_ignore_ascii_case("gemini_api_key")
                    || key.eq_ignore_ascii_case("gemini")
                    || key.eq_ignore_ascii_case("google")
            }
            Self::Ollama => {
                key.eq_ignore_ascii_case("ollama_api_key") || key.eq_ignore_ascii_case("ollama")
            }
        }
    }

    /// Returns the default HTTPS (or `vsock://local`) endpoint for this provider and `model`.
    pub fn default_endpoint(self, model: &str) -> EndpointSpec {
        match self {
            Self::OpenAi => EndpointSpec {
                host: String::from("api.openai.com"),
                port: 443,
                path: String::from("/v1/chat/completions"),
                use_vsock: false,
            },
            Self::Anthropic => EndpointSpec {
                host: String::from("api.anthropic.com"),
                port: 443,
                path: String::from("/v1/messages"),
                use_vsock: false,
            },
            Self::Gemini => EndpointSpec {
                host: String::from("generativelanguage.googleapis.com"),
                port: 443,
                path: format!("/v1beta/models/{model}:streamGenerateContent?alt=sse"),
                use_vsock: false,
            },
            Self::Ollama => EndpointSpec {
                host: String::from("local"),
                port: 11434,
                path: String::from("/api/chat"),
                use_vsock: true,
            },
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai" | "oai" => Some(Self::OpenAi),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "gemini" | "google" => Some(Self::Gemini),
            "ollama" | "local" | "vsock" => Some(Self::Ollama),
            _ => None,
        }
    }

    /// Infers the most likely provider wire format from an endpoint URL/path.
    pub fn detect(endpoint: &EndpointSpec) -> Self {
        if endpoint.use_vsock || endpoint.path.contains("/api/chat") {
            return Self::Ollama;
        }
        let host = endpoint.host.to_ascii_lowercase();
        let path = endpoint.path.to_ascii_lowercase();
        if host.contains("anthropic") || path.contains("/v1/messages") {
            Self::Anthropic
        } else if host.contains("googleapis") || path.contains("generatecontent") {
            Self::Gemini
        } else {
            Self::OpenAi
        }
    }

    /// Returns `true` when `model` equals any provider's built-in default model name.
    pub fn is_any_default_model(model: &str) -> bool {
        matches!(
            model.trim(),
            "gpt-4o-mini" | "claude-sonnet-4-5" | "gemini-2.5-flash" | "llama3.2"
        )
    }

    /// Formats provider-specific protocol headers plus optional direct auth header.
    ///
    /// Prefer broker-side host-bound credential injection (`credential` argument on
    /// `net.https_stream_start`) by passing `api_key = None`.
    pub fn build_headers(self, api_key: Option<&str>) -> String {
        let mut lines = Vec::new();
        lines.push(String::from("Accept: text/event-stream"));
        match self {
            Self::OpenAi => {
                if let Some(k) = api_key.filter(|s| !s.is_empty()) {
                    lines.push(format!("Authorization: Bearer {k}"));
                }
            }
            Self::Anthropic => {
                lines.push(String::from("anthropic-version: 2023-06-01"));
                if let Some(k) = api_key.filter(|s| !s.is_empty()) {
                    lines.push(format!("x-api-key: {k}"));
                }
            }
            Self::Gemini => {
                if let Some(k) = api_key.filter(|s| !s.is_empty()) {
                    lines.push(format!("x-goog-api-key: {k}"));
                }
            }
            Self::Ollama => {
                if let Some(k) = api_key.filter(|s| !s.is_empty()) {
                    lines.push(format!("Authorization: Bearer {k}"));
                }
            }
        }
        lines.join("\n")
    }
}

/// One structured tool call emitted by an LLM turn (canonical or legacy tool name + JSON args).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelToolCall {
    pub id: String,
    pub name: String,
    pub arguments: JsonValue,
}

/// Finalized output of one model turn: optional assistant prose plus zero or more tool calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderTurnReply {
    pub reply: String,
    pub tool_calls: Vec<ModelToolCall>,
}

/// One conversation item fed into multi-turn provider requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentMessage {
    User(String),
    Assistant {
        content: String,
        tool_calls: Vec<ModelToolCall>,
    },
    ToolResult {
        tool_call_id: String,
        name: String,
        content: String,
        is_error: bool,
    },
}

/// Encodes a streaming-enabled multi-turn JSON request in `provider`'s native schema,
/// attaching the real JSON Schema definitions for `tools` from `crates/agent-tools`.
pub fn encode_provider_request(
    provider: LlmProvider,
    model: &str,
    system_prompt: &str,
    history: &[AgentMessage],
    tools: &[&ToolSpec],
    stream: bool,
) -> String {
    match provider {
        LlmProvider::OpenAi | LlmProvider::Ollama => {
            let mut msgs = Vec::with_capacity(history.len() + 1);
            msgs.push(JsonValue::Object(vec![
                (String::from("role"), JsonValue::Str(String::from("system"))),
                (
                    String::from("content"),
                    JsonValue::Str(String::from(system_prompt)),
                ),
            ]));
            for m in history {
                match m {
                    AgentMessage::User(text) => {
                        msgs.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("user"))),
                            (String::from("content"), JsonValue::Str(text.clone())),
                        ]));
                    }
                    AgentMessage::Assistant {
                        content,
                        tool_calls,
                    } => {
                        let mut fields = vec![
                            (
                                String::from("role"),
                                JsonValue::Str(String::from("assistant")),
                            ),
                            (String::from("content"), JsonValue::Str(content.clone())),
                        ];
                        if !tool_calls.is_empty() {
                            let encoded_tcs: Vec<JsonValue> = tool_calls
                                .iter()
                                .map(|tc| {
                                    let args_val = if provider == LlmProvider::Ollama {
                                        tc.arguments.clone()
                                    } else {
                                        JsonValue::Str(serialize_json(&tc.arguments))
                                    };
                                    JsonValue::Object(vec![
                                        (String::from("id"), JsonValue::Str(tc.id.clone())),
                                        (
                                            String::from("type"),
                                            JsonValue::Str(String::from("function")),
                                        ),
                                        (
                                            String::from("function"),
                                            JsonValue::Object(vec![
                                                (
                                                    String::from("name"),
                                                    JsonValue::Str(tc.name.clone()),
                                                ),
                                                (String::from("arguments"), args_val),
                                            ]),
                                        ),
                                    ])
                                })
                                .collect();
                            fields
                                .push((String::from("tool_calls"), JsonValue::Array(encoded_tcs)));
                        }
                        msgs.push(JsonValue::Object(fields));
                    }
                    AgentMessage::ToolResult {
                        tool_call_id,
                        name,
                        content,
                        ..
                    } => {
                        msgs.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("tool"))),
                            (
                                String::from("tool_call_id"),
                                JsonValue::Str(tool_call_id.clone()),
                            ),
                            (String::from("name"), JsonValue::Str(name.clone())),
                            (String::from("content"), JsonValue::Str(content.clone())),
                        ]));
                    }
                }
            }
            let mut fields = vec![
                (String::from("model"), JsonValue::Str(String::from(model))),
                (String::from("stream"), JsonValue::Bool(stream)),
                (String::from("messages"), JsonValue::Array(msgs)),
            ];
            if !tools.is_empty() {
                fields.push((String::from("tools"), tools_to_openai_json(tools)));
            }
            serialize_json(&JsonValue::Object(fields))
        }
        LlmProvider::Anthropic => {
            let mut msgs = Vec::with_capacity(history.len());
            let mut idx = 0usize;
            while idx < history.len() {
                match &history[idx] {
                    AgentMessage::User(text) => {
                        msgs.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("user"))),
                            (String::from("content"), JsonValue::Str(text.clone())),
                        ]));
                        idx += 1;
                    }
                    AgentMessage::Assistant {
                        content,
                        tool_calls,
                    } => {
                        let mut blocks = Vec::new();
                        if !content.is_empty() {
                            blocks.push(JsonValue::Object(vec![
                                (String::from("type"), JsonValue::Str(String::from("text"))),
                                (String::from("text"), JsonValue::Str(content.clone())),
                            ]));
                        }
                        for tc in tool_calls {
                            blocks.push(JsonValue::Object(vec![
                                (
                                    String::from("type"),
                                    JsonValue::Str(String::from("tool_use")),
                                ),
                                (String::from("id"), JsonValue::Str(tc.id.clone())),
                                (String::from("name"), JsonValue::Str(tc.name.clone())),
                                (String::from("input"), tc.arguments.clone()),
                            ]));
                        }
                        msgs.push(JsonValue::Object(vec![
                            (
                                String::from("role"),
                                JsonValue::Str(String::from("assistant")),
                            ),
                            (String::from("content"), JsonValue::Array(blocks)),
                        ]));
                        idx += 1;
                    }
                    AgentMessage::ToolResult { .. } => {
                        // Batch consecutive tool results into one Anthropic user turn.
                        let mut blocks = Vec::new();
                        while let Some(AgentMessage::ToolResult {
                            tool_call_id,
                            content,
                            is_error,
                            ..
                        }) = history.get(idx)
                        {
                            let mut entry = vec![
                                (
                                    String::from("type"),
                                    JsonValue::Str(String::from("tool_result")),
                                ),
                                (
                                    String::from("tool_use_id"),
                                    JsonValue::Str(tool_call_id.clone()),
                                ),
                                (String::from("content"), JsonValue::Str(content.clone())),
                            ];
                            if *is_error {
                                entry.push((String::from("is_error"), JsonValue::Bool(true)));
                            }
                            blocks.push(JsonValue::Object(entry));
                            idx += 1;
                        }
                        msgs.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("user"))),
                            (String::from("content"), JsonValue::Array(blocks)),
                        ]));
                    }
                }
            }
            let mut fields = vec![
                (String::from("model"), JsonValue::Str(String::from(model))),
                (String::from("max_tokens"), JsonValue::Int(2048)),
                (String::from("stream"), JsonValue::Bool(stream)),
                (
                    String::from("system"),
                    JsonValue::Str(String::from(system_prompt)),
                ),
                (String::from("messages"), JsonValue::Array(msgs)),
            ];
            if !tools.is_empty() {
                fields.push((String::from("tools"), tools_to_anthropic_json(tools)));
            }
            serialize_json(&JsonValue::Object(fields))
        }
        LlmProvider::Gemini => {
            let mut contents = Vec::with_capacity(history.len());
            let mut idx = 0usize;
            while idx < history.len() {
                match &history[idx] {
                    AgentMessage::User(text) => {
                        contents.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("user"))),
                            (
                                String::from("parts"),
                                JsonValue::Array(vec![JsonValue::Object(vec![(
                                    String::from("text"),
                                    JsonValue::Str(text.clone()),
                                )])]),
                            ),
                        ]));
                        idx += 1;
                    }
                    AgentMessage::Assistant {
                        content,
                        tool_calls,
                    } => {
                        let mut parts = Vec::new();
                        if !content.is_empty() {
                            parts.push(JsonValue::Object(vec![(
                                String::from("text"),
                                JsonValue::Str(content.clone()),
                            )]));
                        }
                        for tc in tool_calls {
                            parts.push(JsonValue::Object(vec![(
                                String::from("functionCall"),
                                JsonValue::Object(vec![
                                    (String::from("name"), JsonValue::Str(tc.name.clone())),
                                    (String::from("args"), tc.arguments.clone()),
                                ]),
                            )]));
                        }
                        contents.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("model"))),
                            (String::from("parts"), JsonValue::Array(parts)),
                        ]));
                        idx += 1;
                    }
                    AgentMessage::ToolResult { .. } => {
                        let mut parts = Vec::new();
                        while let Some(AgentMessage::ToolResult { name, content, .. }) =
                            history.get(idx)
                        {
                            parts.push(JsonValue::Object(vec![(
                                String::from("functionResponse"),
                                JsonValue::Object(vec![
                                    (String::from("name"), JsonValue::Str(name.clone())),
                                    (
                                        String::from("response"),
                                        JsonValue::Object(vec![(
                                            String::from("result"),
                                            JsonValue::Str(content.clone()),
                                        )]),
                                    ),
                                ]),
                            )]));
                            idx += 1;
                        }
                        contents.push(JsonValue::Object(vec![
                            (String::from("role"), JsonValue::Str(String::from("user"))),
                            (String::from("parts"), JsonValue::Array(parts)),
                        ]));
                    }
                }
            }
            let mut fields = vec![
                (
                    String::from("systemInstruction"),
                    JsonValue::Object(vec![(
                        String::from("parts"),
                        JsonValue::Array(vec![JsonValue::Object(vec![(
                            String::from("text"),
                            JsonValue::Str(String::from(system_prompt)),
                        )])]),
                    )]),
                ),
                (String::from("contents"), JsonValue::Array(contents)),
            ];
            if !tools.is_empty() {
                fields.push((String::from("tools"), tools_to_gemini_json(tools)));
            }
            serialize_json(&JsonValue::Object(fields))
        }
    }
}

#[derive(Clone, Debug, Default)]
struct StreamToolSlot {
    wire_index: Option<usize>,
    id: String,
    name: String,
    args_json: String,
    direct_args: Option<JsonValue>,
}

/// Incremental multi-provider stream accumulator assembling live text tokens and
/// multiple streamed tool calls across OpenAI, Anthropic, Gemini, and Ollama formats.
#[derive(Clone, Debug)]
pub struct StreamTurnAccumulator {
    provider: LlmProvider,
    pub text: String,
    tool_slots: Vec<StreamToolSlot>,
    pub saw_sse: bool,
    pub chunks_received: usize,
    raw_fallback: String,
}

impl StreamTurnAccumulator {
    pub const fn new(provider: LlmProvider) -> Self {
        Self {
            provider,
            text: String::new(),
            tool_slots: Vec::new(),
            saw_sse: false,
            chunks_received: 0,
            raw_fallback: String::new(),
        }
    }

    /// Records raw response text in case the server returned a non-streaming JSON body.
    pub fn record_raw(&mut self, chunk: &str) {
        if self.raw_fallback.len() + chunk.len() <= MAX_RAW_FALLBACK_BYTES {
            self.raw_fallback.push_str(chunk);
        }
    }

    fn slot_for_index(&mut self, wire_index: usize) -> &mut StreamToolSlot {
        if let Some(pos) = self
            .tool_slots
            .iter()
            .position(|slot| slot.wire_index == Some(wire_index))
        {
            return &mut self.tool_slots[pos];
        }
        self.tool_slots.push(StreamToolSlot {
            wire_index: Some(wire_index),
            ..StreamToolSlot::default()
        });
        let last = self.tool_slots.len() - 1;
        &mut self.tool_slots[last]
    }

    /// Processes one decoded [`SseEvent`] and returns any newly streamed text delta
    /// so the UI can paint tokens immediately.
    pub fn push_event(&mut self, ev: &SseEvent) -> Option<String> {
        if ev.is_done || ev.data.trim().is_empty() {
            self.saw_sse = true;
            return None;
        }
        let Ok(json) = parse_json(&ev.data) else {
            return None;
        };
        self.saw_sse = true;
        self.chunks_received += 1;

        let mut delta_out = String::new();

        // 1. OpenAI SSE: `choices[0].delta.{content, tool_calls[]}` (plus non-stream `message`).
        if let Some(choices) = json.get("choices").and_then(JsonValue::as_array)
            && let Some(first) = choices.first()
        {
            if let Some(delta) = first.get("delta") {
                if let Some(t) = delta.get("content").and_then(JsonValue::as_str) {
                    delta_out.push_str(t);
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(JsonValue::as_array) {
                    for (pos, tc) in tcs.iter().enumerate() {
                        let wire_idx = tc
                            .get("index")
                            .and_then(JsonValue::as_u64)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(pos);
                        let slot = self.slot_for_index(wire_idx);
                        if let Some(id) = tc.get("id").and_then(JsonValue::as_str)
                            && !id.is_empty()
                        {
                            slot.id = String::from(id);
                        }
                        if let Some(func) = tc.get("function") {
                            if let Some(n) = func.get("name").and_then(JsonValue::as_str) {
                                slot.name.push_str(n);
                            }
                            if let Some(a) = func.get("arguments").and_then(JsonValue::as_str) {
                                slot.args_json.push_str(a);
                            } else if let Some(obj @ JsonValue::Object(_)) = func.get("arguments") {
                                slot.direct_args = Some(obj.clone());
                            }
                        }
                    }
                }
            } else if let Some(msg) = first.get("message")
                && let Ok(parsed) = parse_openai_message(msg)
            {
                delta_out.push_str(&parsed.reply);
                for tc in parsed.tool_calls {
                    self.tool_slots.push(StreamToolSlot {
                        wire_index: None,
                        id: tc.id,
                        name: tc.name,
                        args_json: String::new(),
                        direct_args: Some(tc.arguments),
                    });
                }
            }
        }

        // 2. Anthropic SSE: `content_block_start` (`tool_use`) & `content_block_delta`.
        let ev_type = json
            .get("type")
            .and_then(JsonValue::as_str)
            .unwrap_or(ev.event.as_str());
        if ev_type == "content_block_start"
            && let Some(cb) = json.get("content_block")
            && cb.get("type").and_then(JsonValue::as_str) == Some("tool_use")
        {
            let wire_idx = json
                .get("index")
                .and_then(JsonValue::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(self.tool_slots.len());
            let slot = self.slot_for_index(wire_idx);
            if let Some(id) = cb.get("id").and_then(JsonValue::as_str) {
                slot.id = String::from(id);
            }
            if let Some(n) = cb.get("name").and_then(JsonValue::as_str) {
                slot.name = String::from(n);
            }
            if let Some(inp @ JsonValue::Object(entries)) = cb.get("input")
                && !entries.is_empty()
            {
                slot.direct_args = Some(inp.clone());
            }
        } else if ev_type == "content_block_delta"
            && let Some(delta) = json.get("delta")
        {
            if let Some(t) = delta.get("text").and_then(JsonValue::as_str) {
                delta_out.push_str(t);
            }
            if let Some(pj) = delta.get("partial_json").and_then(JsonValue::as_str) {
                if let Some(wire_idx) = json
                    .get("index")
                    .and_then(JsonValue::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                {
                    let slot = self.slot_for_index(wire_idx);
                    slot.args_json.push_str(pj);
                } else if let Some(slot) = self.tool_slots.last_mut() {
                    slot.args_json.push_str(pj);
                }
            }
        }

        // 3. Gemini SSE: `candidates[0].content.parts[]` (`text` or multiple `functionCall`s).
        if let Some(cands) = json.get("candidates").and_then(JsonValue::as_array)
            && let Some(first) = cands.first()
            && let Some(parts) = first
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(JsonValue::as_array)
        {
            for part in parts {
                if let Some(t) = part.get("text").and_then(JsonValue::as_str) {
                    delta_out.push_str(t);
                }
                if let Some(fc) = part.get("functionCall")
                    && let Some(name) = fc.get("name").and_then(JsonValue::as_str)
                {
                    let args = fc
                        .get("args")
                        .cloned()
                        .unwrap_or_else(|| JsonValue::Object(Vec::new()));
                    let seq = self.tool_slots.len() + 1;
                    self.tool_slots.push(StreamToolSlot {
                        wire_index: None,
                        id: format!("call_gemini_{seq}"),
                        name: String::from(name),
                        args_json: String::new(),
                        direct_args: Some(args),
                    });
                }
            }
        }

        // 4. Ollama NDJSON: `message.{content, tool_calls[]}`.
        if let Some(msg) = json.get("message") {
            if let Some(t) = msg.get("content").and_then(JsonValue::as_str) {
                delta_out.push_str(t);
            }
            if let Some(tcs) = msg.get("tool_calls").and_then(JsonValue::as_array) {
                for tc in tcs {
                    if let Some(func) = tc.get("function")
                        && let Some(name) = func.get("name").and_then(JsonValue::as_str)
                    {
                        let args = match func.get("arguments") {
                            Some(JsonValue::Str(s)) => {
                                parse_json(s).unwrap_or(JsonValue::Object(Vec::new()))
                            }
                            Some(obj @ JsonValue::Object(_)) => obj.clone(),
                            _ => JsonValue::Object(Vec::new()),
                        };
                        let seq = self.tool_slots.len() + 1;
                        let id = tc
                            .get("id")
                            .and_then(JsonValue::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| format!("call_ollama_{seq}"));
                        self.tool_slots.push(StreamToolSlot {
                            wire_index: None,
                            id,
                            name: String::from(name),
                            args_json: String::new(),
                            direct_args: Some(args),
                        });
                    }
                }
            }
        }

        if !delta_out.is_empty() {
            self.text.push_str(&delta_out);
            Some(delta_out)
        } else {
            None
        }
    }

    /// Finalizes the streamed turn into a [`ProviderTurnReply`] containing reply prose
    /// plus all accumulated tool calls, or falls back to non-streaming JSON responses.
    pub fn finalize(&self) -> Result<ProviderTurnReply, &'static str> {
        let mut tool_calls = Vec::new();
        for (idx, slot) in self.tool_slots.iter().enumerate() {
            if slot.name.is_empty() {
                continue;
            }
            let arguments = if let Some(ref direct) = slot.direct_args {
                direct.clone()
            } else if slot.args_json.trim().is_empty() {
                JsonValue::Object(Vec::new())
            } else {
                parse_json(&slot.args_json).map_err(|_| "invalid_stream_tool_args")?
            };
            let id = if slot.id.is_empty() {
                format!("call_{}", idx + 1)
            } else {
                slot.id.clone()
            };
            tool_calls.push(ModelToolCall {
                id,
                name: slot.name.clone(),
                arguments,
            });
        }

        if self.saw_sse && (!self.text.is_empty() || !tool_calls.is_empty()) {
            return Ok(ProviderTurnReply {
                reply: String::from(self.text.trim()),
                tool_calls,
            });
        }

        let raw = self.raw_fallback.trim();
        if raw.is_empty() {
            return Err("empty_stream_response");
        }
        parse_non_streaming_provider_json(raw, self.provider)
    }
}

/// Parses a non-streaming JSON response across OpenAI, Anthropic, Gemini, Ollama, and compact shapes.
pub fn parse_non_streaming_provider_json(
    raw: &str,
    _provider: LlmProvider,
) -> Result<ProviderTurnReply, &'static str> {
    let json = parse_json(raw).map_err(|_| "invalid_json")?;

    if json.get("error").is_some() {
        return Err("provider_error_response");
    }

    // OpenAI Chat Completions: `{ "choices": [ { "message": ... } ] }`.
    if let Some(choices) = json.get("choices").and_then(JsonValue::as_array)
        && let Some(first) = choices.first()
        && let Some(msg) = first.get("message")
    {
        return parse_openai_message(msg);
    }

    // Anthropic Messages: `{ "content": [ { "type": "text"|"tool_use", ... } ] }`.
    if let Some(blocks) = json.get("content").and_then(JsonValue::as_array) {
        let mut reply = String::new();
        let mut tool_calls = Vec::new();
        for (idx, b) in blocks.iter().enumerate() {
            if let Some(t) = b.get("text").and_then(JsonValue::as_str) {
                reply.push_str(t);
            }
            if b.get("type").and_then(JsonValue::as_str) == Some("tool_use")
                && let Some(n) = b.get("name").and_then(JsonValue::as_str)
            {
                let id = b
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("call_anth_{}", idx + 1));
                let inp = b
                    .get("input")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Object(Vec::new()));
                tool_calls.push(ModelToolCall {
                    id,
                    name: String::from(n),
                    arguments: inp,
                });
            }
        }
        if !reply.is_empty() || !tool_calls.is_empty() {
            return Ok(ProviderTurnReply {
                reply: String::from(reply.trim()),
                tool_calls,
            });
        }
    }

    // Gemini GenerateContent: `{ "candidates": [ { "content": { "parts": [...] } } ] }`.
    if let Some(cands) = json.get("candidates").and_then(JsonValue::as_array)
        && let Some(first) = cands.first()
        && let Some(parts) = first
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(JsonValue::as_array)
    {
        let mut reply = String::new();
        let mut tool_calls = Vec::new();
        for (idx, part) in parts.iter().enumerate() {
            if let Some(t) = part.get("text").and_then(JsonValue::as_str) {
                reply.push_str(t);
            }
            if let Some(fc) = part.get("functionCall")
                && let Some(name) = fc.get("name").and_then(JsonValue::as_str)
            {
                let args = fc
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Object(Vec::new()));
                tool_calls.push(ModelToolCall {
                    id: format!("call_gemini_{}", idx + 1),
                    name: String::from(name),
                    arguments: args,
                });
            }
        }
        if !reply.is_empty() || !tool_calls.is_empty() {
            return Ok(ProviderTurnReply {
                reply: String::from(reply.trim()),
                tool_calls,
            });
        }
    }

    // Ollama `{ "message": { "content": ..., "tool_calls": [...] } }`.
    if let Some(msg) = json.get("message") {
        return parse_openai_message(msg);
    }

    // Compact `{ "reply": ..., "tool": { "name": ..., ... } }`.
    if json.get("reply").is_some() || json.get("tool").is_some() {
        let reply = json
            .get("reply")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        let mut tool_calls = Vec::new();
        if let Some(tool_obj) = json.get("tool") {
            let name = tool_obj
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or("missing_tool_name")?;
            tool_calls.push(ModelToolCall {
                id: String::from("call_1"),
                name: String::from(name),
                arguments: tool_obj.clone(),
            });
        }
        if !reply.is_empty() || !tool_calls.is_empty() {
            return Ok(ProviderTurnReply {
                reply: String::from(reply),
                tool_calls,
            });
        }
    }

    Err("unrecognized_provider_response")
}

fn parse_openai_message(msg: &JsonValue) -> Result<ProviderTurnReply, &'static str> {
    let content = msg
        .get("content")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim();

    let mut tool_calls = Vec::new();
    if let Some(tcs) = msg.get("tool_calls").and_then(JsonValue::as_array) {
        for (idx, tc) in tcs.iter().enumerate() {
            let Some(func) = tc.get("function") else {
                continue;
            };
            let name = func
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or("missing_tool_name")?;
            let arguments = match func.get("arguments") {
                Some(JsonValue::Str(s)) => {
                    if s.trim().is_empty() {
                        JsonValue::Object(Vec::new())
                    } else {
                        parse_json(s).map_err(|_| "invalid_tool_args")?
                    }
                }
                Some(obj @ JsonValue::Object(_)) => obj.clone(),
                None | Some(JsonValue::Null) => JsonValue::Object(Vec::new()),
                _ => return Err("invalid_tool_args"),
            };
            let id = tc
                .get("id")
                .and_then(JsonValue::as_str)
                .map(String::from)
                .unwrap_or_else(|| format!("call_{}", idx + 1));
            tool_calls.push(ModelToolCall {
                id,
                name: String::from(name),
                arguments,
            });
        }
    }

    if tool_calls.is_empty()
        && content.starts_with('{')
        && let Ok(inner) = parse_json(content)
        && (inner.get("reply").is_some() || inner.get("tool").is_some())
    {
        let reply = inner
            .get("reply")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();
        if let Some(tool_obj) = inner.get("tool")
            && let Some(name) = tool_obj.get("name").and_then(JsonValue::as_str)
        {
            tool_calls.push(ModelToolCall {
                id: String::from("call_1"),
                name: String::from(name),
                arguments: tool_obj.clone(),
            });
        }
        return Ok(ProviderTurnReply {
            reply: String::from(reply),
            tool_calls,
        });
    }

    Ok(ProviderTurnReply {
        reply: String::from(content),
        tool_calls,
    })
}

/// Extracts a concise human-readable error message from a provider HTTP error body.
pub fn extract_provider_error_message(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(json) = parse_json(trimmed) {
        if let Some(msg) = json.get("error").and_then(|e| {
            e.get("message")
                .and_then(JsonValue::as_str)
                .or_else(|| e.as_str())
        }) {
            let clip: String = msg.chars().take(160).collect();
            return Some(clip);
        }
        if let Some(msg) = json.get("message").and_then(JsonValue::as_str) {
            let clip: String = msg.chars().take(160).collect();
            return Some(clip);
        }
    }
    let clip: String = trimmed.chars().take(120).collect();
    Some(clip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_agent_tools::CANONICAL_TOOLS;
    use rustic_net::SseDecoder;

    #[test]
    fn encodes_canonical_20_tool_schemas_for_all_four_providers() {
        let tools: Vec<&ToolSpec> = CANONICAL_TOOLS.iter().collect();
        let history = vec![AgentMessage::User(String::from("inspect /work"))];

        for provider in [
            LlmProvider::OpenAi,
            LlmProvider::Anthropic,
            LlmProvider::Gemini,
            LlmProvider::Ollama,
        ] {
            let body = encode_provider_request(
                provider,
                provider.default_model(),
                "System rule",
                &history,
                &tools,
                true,
            );
            let parsed = parse_json(&body).expect("encoded request must be valid JSON");
            let encoded_tools = parsed
                .get("tools")
                .and_then(JsonValue::as_array)
                .expect("provider request must include tools array");
            if provider == LlmProvider::Gemini {
                let decls = encoded_tools[0]
                    .get("functionDeclarations")
                    .and_then(JsonValue::as_array)
                    .expect("gemini functionDeclarations");
                assert_eq!(decls.len(), 20);
            } else {
                assert_eq!(encoded_tools.len(), 20);
            }
        }
    }

    #[test]
    fn streams_multiple_openai_sse_tool_calls_in_one_turn() {
        let stream = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Reading files...\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_a\",\"function\":{\"name\":\"fs_read\",\"arguments\":\"{\\\"path\\\":\\\"/work/a.txt\\\"}\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_b\",\"function\":{\"name\":\"fs_list\",\"arguments\":\"{\\\"path\\\":\\\"/work\\\"}\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let mut dec = SseDecoder::new();
        let mut acc = StreamTurnAccumulator::new(LlmProvider::OpenAi);
        for ev in dec.feed(stream.as_bytes()).unwrap() {
            let _ = acc.push_event(&ev);
        }
        let done = acc.finalize().unwrap();
        assert_eq!(done.reply, "Reading files...");
        assert_eq!(done.tool_calls.len(), 2);
        assert_eq!(done.tool_calls[0].id, "call_a");
        assert_eq!(done.tool_calls[0].name, "fs_read");
        assert_eq!(done.tool_calls[1].id, "call_b");
        assert_eq!(done.tool_calls[1].name, "fs_list");
    }

    #[test]
    fn streams_anthropic_gemini_and_ollama_multiple_tool_calls() {
        let anth = concat!(
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Checking\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"fs_read\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"/work/x\\\"}\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_2\",\"name\":\"mission_open\",\"input\":{\"scope\":\"/work\"}}}\n\n"
        );
        let mut adec = SseDecoder::new();
        let mut aacc = StreamTurnAccumulator::new(LlmProvider::Anthropic);
        for ev in adec.feed(anth.as_bytes()).unwrap() {
            let _ = aacc.push_event(&ev);
        }
        let adone = aacc.finalize().unwrap();
        assert_eq!(adone.reply, "Checking");
        assert_eq!(adone.tool_calls.len(), 2);
        assert_eq!(adone.tool_calls[0].name, "fs_read");
        assert_eq!(adone.tool_calls[1].name, "mission_open");

        let gemini = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini\"},{\"functionCall\":{\"name\":\"fs_list\",\"args\":{\"path\":\"/work\"}}},{\"functionCall\":{\"name\":\"session_info\",\"args\":{}}}]}}]}\n\n";
        let mut gdec = SseDecoder::new();
        let mut gacc = StreamTurnAccumulator::new(LlmProvider::Gemini);
        for ev in gdec.feed(gemini.as_bytes()).unwrap() {
            let _ = gacc.push_event(&ev);
        }
        let gdone = gacc.finalize().unwrap();
        assert_eq!(gdone.tool_calls.len(), 2);

        let ollama = "{\"message\":{\"content\":\"Local\",\"tool_calls\":[{\"function\":{\"name\":\"fs_list\",\"arguments\":{\"path\":\"/work\"}}},{\"function\":{\"name\":\"session_info\",\"arguments\":{}}}]},\"done\":true}\n";
        let mut odec = SseDecoder::new();
        let mut oacc = StreamTurnAccumulator::new(LlmProvider::Ollama);
        for ev in odec.feed(ollama.as_bytes()).unwrap() {
            let _ = oacc.push_event(&ev);
        }
        let odone = oacc.finalize().unwrap();
        assert_eq!(odone.tool_calls.len(), 2);
    }
}
