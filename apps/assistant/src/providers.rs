// SPDX-License-Identifier: Apache-2.0
//! Multi-provider streaming LLM codecs (OpenAI, Anthropic, Gemini, Ollama) for
//! RusticOS Copilot (`/bin/assistant.elf`, M62).
//!
//! Encodes native multi-turn tool-loop payloads with `stream: true`, builds provider
//! authentication headers from RusticOS keyring secrets, and incrementally parses
//! WHATWG SSE (`text/event-stream`) and Ollama NDJSON deltas into live text tokens
//! plus structured [`ToolCall`] invocations.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::SseEvent;
use rustic_rbus::{JsonValue, parse_json, serialize_json};

use crate::client::{
    AssistantReply, EndpointSpec, ToolCall, parse_chat_response, parse_named_tool,
};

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

    /// Formats provider-specific authentication and protocol headers (`"Name: Value\n..."`).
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

/// One conversation turn fed into multi-step provider prompts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentMessage {
    pub role: &'static str,
    pub content: String,
}

const SYSTEM_PROMPT: &str = "You are RusticOS v2 Copilot. Use RBus semantic tools (vfs.list, vfs.read, mission.step, vfs.write, ui.windows, ui.tree, ui.action, sys.telemetry, sys.power_info, pkg.list, pkg.slots, sys.open_file, index.search, snap.diff). Prefer mission.step to stage edits safely in a CoW Mission Sandbox for Agent Guard visual review.";

/// Encodes a streaming-enabled multi-turn JSON request in `provider`'s native schema.
pub fn encode_provider_request(
    provider: LlmProvider,
    model: &str,
    history: &[AgentMessage],
    context_summary: &str,
    stream: bool,
) -> String {
    let sys = if context_summary.is_empty() {
        String::from(SYSTEM_PROMPT)
    } else {
        format!("{SYSTEM_PROMPT}\n[os_context] {context_summary}")
    };

    match provider {
        LlmProvider::OpenAi | LlmProvider::Ollama => {
            let mut msgs = Vec::with_capacity(history.len() + 1);
            msgs.push(JsonValue::Object(vec![
                (String::from("role"), JsonValue::Str(String::from("system"))),
                (String::from("content"), JsonValue::Str(sys)),
            ]));
            for m in history {
                msgs.push(JsonValue::Object(vec![
                    (String::from("role"), JsonValue::Str(String::from(m.role))),
                    (String::from("content"), JsonValue::Str(m.content.clone())),
                ]));
            }
            let body = JsonValue::Object(vec![
                (String::from("model"), JsonValue::Str(String::from(model))),
                (String::from("stream"), JsonValue::Bool(stream)),
                (String::from("messages"), JsonValue::Array(msgs)),
            ]);
            serialize_json(&body)
        }
        LlmProvider::Anthropic => {
            let mut msgs = Vec::with_capacity(history.len());
            for m in history {
                let role = if m.role == "assistant" {
                    "assistant"
                } else {
                    "user"
                };
                msgs.push(JsonValue::Object(vec![
                    (String::from("role"), JsonValue::Str(String::from(role))),
                    (String::from("content"), JsonValue::Str(m.content.clone())),
                ]));
            }
            let body = JsonValue::Object(vec![
                (String::from("model"), JsonValue::Str(String::from(model))),
                (String::from("max_tokens"), JsonValue::Int(1024)),
                (String::from("stream"), JsonValue::Bool(stream)),
                (String::from("system"), JsonValue::Str(sys)),
                (String::from("messages"), JsonValue::Array(msgs)),
            ]);
            serialize_json(&body)
        }
        LlmProvider::Gemini => {
            let mut contents = Vec::with_capacity(history.len());
            for m in history {
                let role = if m.role == "assistant" {
                    "model"
                } else {
                    "user"
                };
                contents.push(JsonValue::Object(vec![
                    (String::from("role"), JsonValue::Str(String::from(role))),
                    (
                        String::from("parts"),
                        JsonValue::Array(vec![JsonValue::Object(vec![(
                            String::from("text"),
                            JsonValue::Str(m.content.clone()),
                        )])]),
                    ),
                ]));
            }
            let body = JsonValue::Object(vec![
                (
                    String::from("systemInstruction"),
                    JsonValue::Object(vec![(
                        String::from("parts"),
                        JsonValue::Array(vec![JsonValue::Object(vec![(
                            String::from("text"),
                            JsonValue::Str(sys),
                        )])]),
                    )]),
                ),
                (String::from("contents"), JsonValue::Array(contents)),
            ]);
            serialize_json(&body)
        }
    }
}

/// Incremental multi-provider stream accumulator assembling live text tokens and
/// streamed tool calls across OpenAI, Anthropic, Gemini, and Ollama wire formats.
#[derive(Clone, Debug)]
pub struct StreamTurnAccumulator {
    provider: LlmProvider,
    pub text: String,
    pub tool_name: String,
    pub tool_args_json: String,
    pub direct_tool: Option<ToolCall>,
    pub saw_sse: bool,
    pub chunks_received: usize,
    raw_fallback: String,
}

impl StreamTurnAccumulator {
    pub const fn new(provider: LlmProvider) -> Self {
        Self {
            provider,
            text: String::new(),
            tool_name: String::new(),
            tool_args_json: String::new(),
            direct_tool: None,
            saw_sse: false,
            chunks_received: 0,
            raw_fallback: String::new(),
        }
    }

    /// Records raw response text in case the server returned a non-streaming JSON body.
    pub fn record_raw(&mut self, chunk: &str) {
        if self.raw_fallback.len() + chunk.len() <= 32_768 {
            self.raw_fallback.push_str(chunk);
        }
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

        // 1. OpenAI SSE: `choices[0].delta.{content, tool_calls}` (also tolerates non-stream `message`).
        if let Some(choices) = json.get("choices").and_then(JsonValue::as_array)
            && let Some(first) = choices.first()
        {
            if let Some(delta) = first.get("delta") {
                if let Some(t) = delta.get("content").and_then(JsonValue::as_str) {
                    delta_out.push_str(t);
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(JsonValue::as_array)
                    && let Some(tc) = tcs.first()
                    && let Some(func) = tc.get("function")
                {
                    if let Some(n) = func.get("name").and_then(JsonValue::as_str) {
                        self.tool_name.push_str(n);
                    }
                    if let Some(a) = func.get("arguments").and_then(JsonValue::as_str) {
                        self.tool_args_json.push_str(a);
                    }
                }
            } else if first.get("message").is_some()
                && let Ok(full) = parse_chat_response(&ev.data)
            {
                delta_out.push_str(&full.reply);
                if full.tool.is_some() {
                    self.direct_tool = full.tool;
                }
            }
        }

        // 2. Anthropic SSE: `content_block_start` (`tool_use`) & `content_block_delta` (`text_delta`/`input_json_delta`).
        let ev_type = json
            .get("type")
            .and_then(JsonValue::as_str)
            .unwrap_or(ev.event.as_str());
        if ev_type == "content_block_start"
            && let Some(cb) = json.get("content_block")
            && cb.get("type").and_then(JsonValue::as_str) == Some("tool_use")
        {
            if let Some(n) = cb.get("name").and_then(JsonValue::as_str) {
                self.tool_name = String::from(n);
            }
            if let Some(inp @ JsonValue::Object(entries)) = cb.get("input")
                && !entries.is_empty()
                && let Ok(tool) = parse_named_tool(&self.tool_name, inp)
            {
                self.direct_tool = Some(tool);
            }
        } else if ev_type == "content_block_delta"
            && let Some(delta) = json.get("delta")
        {
            if let Some(t) = delta.get("text").and_then(JsonValue::as_str) {
                delta_out.push_str(t);
            }
            if let Some(pj) = delta.get("partial_json").and_then(JsonValue::as_str) {
                self.tool_args_json.push_str(pj);
            }
        }

        // 3. Gemini SSE: `candidates[0].content.parts[]` (`text` or `functionCall`).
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
                    if let Ok(tool) = parse_named_tool(name, &args) {
                        self.direct_tool = Some(tool);
                    }
                }
            }
        }

        // 4. Ollama NDJSON: `message.{content, tool_calls}`.
        if let Some(msg) = json.get("message") {
            if let Some(t) = msg.get("content").and_then(JsonValue::as_str) {
                delta_out.push_str(t);
            }
            if let Some(tcs) = msg.get("tool_calls").and_then(JsonValue::as_array)
                && let Some(tc) = tcs.first()
                && let Some(func) = tc.get("function")
                && let Some(name) = func.get("name").and_then(JsonValue::as_str)
            {
                let args = match func.get("arguments") {
                    Some(JsonValue::Str(s)) => {
                        parse_json(s).unwrap_or(JsonValue::Object(Vec::new()))
                    }
                    Some(obj @ JsonValue::Object(_)) => obj.clone(),
                    _ => JsonValue::Object(Vec::new()),
                };
                if let Ok(tool) = parse_named_tool(name, &args) {
                    self.direct_tool = Some(tool);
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

    /// Finalizes the streamed turn into an [`AssistantReply`], resolving streamed
    /// tool arguments or falling back cleanly to non-streaming JSON responses.
    pub fn finalize(&self) -> Result<AssistantReply, &'static str> {
        let mut tool = self.direct_tool.clone();
        if tool.is_none() && !self.tool_name.is_empty() {
            let args_json = if self.tool_args_json.trim().is_empty() {
                JsonValue::Object(Vec::new())
            } else {
                parse_json(&self.tool_args_json).map_err(|_| "invalid_stream_tool_args")?
            };
            tool = Some(parse_named_tool(&self.tool_name, &args_json)?);
        }

        if self.saw_sse && (!self.text.is_empty() || tool.is_some()) {
            return Ok(AssistantReply {
                reply: String::from(self.text.trim()),
                tool,
            });
        }

        // Non-streaming fallback (OpenAI / Anthropic / Gemini / compact JSON).
        let raw = self.raw_fallback.trim();
        if raw.is_empty() {
            return Err("empty_stream_response");
        }
        if let Ok(resp) = parse_chat_response(raw) {
            return Ok(resp);
        }
        let json = parse_json(raw).map_err(|_| "invalid_json")?;
        // Non-streaming Anthropic `{ content: [ {type:"text",text:...}, {type:"tool_use",...} ] }`.
        if let Some(blocks) = json.get("content").and_then(JsonValue::as_array) {
            let mut reply = String::new();
            let mut found_tool = None;
            for b in blocks {
                if let Some(t) = b.get("text").and_then(JsonValue::as_str) {
                    reply.push_str(t);
                }
                if b.get("type").and_then(JsonValue::as_str) == Some("tool_use")
                    && let Some(n) = b.get("name").and_then(JsonValue::as_str)
                {
                    let inp = b
                        .get("input")
                        .cloned()
                        .unwrap_or_else(|| JsonValue::Object(Vec::new()));
                    found_tool = parse_named_tool(n, &inp).ok();
                }
            }
            return Ok(AssistantReply {
                reply,
                tool: found_tool,
            });
        }
        let _ = self.provider;
        Err("unrecognized_provider_response")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_net::SseDecoder;

    #[test]
    fn streams_openai_sse_tokens_and_fragmented_tool_call() {
        let stream = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"Checking \"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"power...\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"sys.power_info\",\"arguments\":\"{}\"}}]}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let mut dec = SseDecoder::new();
        let mut acc = StreamTurnAccumulator::new(LlmProvider::OpenAi);
        let mut deltas = Vec::new();
        for ev in dec.feed(stream.as_bytes()).unwrap() {
            if let Some(d) = acc.push_event(&ev) {
                deltas.push(d);
            }
        }
        assert_eq!(deltas, vec!["Checking ", "power..."]);
        let done = acc.finalize().unwrap();
        assert_eq!(done.reply, "Checking power...");
        assert_eq!(done.tool, Some(ToolCall::SysPowerInfo));
    }

    #[test]
    fn streams_anthropic_sse_text_and_tool_use_deltas() {
        let stream = concat!(
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Staging patch\"}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"mission.step\",\"input\":{}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"/work/out.txt\\\",\"}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"content\\\":\\\"ok\\\"}\"}}\n\n"
        );
        let mut dec = SseDecoder::new();
        let mut acc = StreamTurnAccumulator::new(LlmProvider::Anthropic);
        for ev in dec.feed(stream.as_bytes()).unwrap() {
            let _ = acc.push_event(&ev);
        }
        let done = acc.finalize().unwrap();
        assert_eq!(done.reply, "Staging patch");
        assert_eq!(
            done.tool,
            Some(ToolCall::MissionStage {
                path: String::from("/work/out.txt"),
                content: String::from("ok"),
            })
        );
    }

    #[test]
    fn streams_gemini_sse_and_ollama_ndjson() {
        let gemini = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini \"},{\"functionCall\":{\"name\":\"pkg.list\",\"args\":{}}}]}}]}\n\n";
        let mut gdec = SseDecoder::new();
        let mut gacc = StreamTurnAccumulator::new(LlmProvider::Gemini);
        for ev in gdec.feed(gemini.as_bytes()).unwrap() {
            let _ = gacc.push_event(&ev);
        }
        let gdone = gacc.finalize().unwrap();
        assert_eq!(gdone.reply, "Gemini");
        assert_eq!(gdone.tool, Some(ToolCall::PkgList));

        let ollama = "{\"message\":{\"content\":\"Local \"},\"done\":false}\n{\"message\":{\"content\":\"LLM\",\"tool_calls\":[{\"function\":{\"name\":\"ui.windows\",\"arguments\":{}}}]},\"done\":true}\n";
        let mut odec = SseDecoder::new();
        let mut oacc = StreamTurnAccumulator::new(LlmProvider::Ollama);
        for ev in odec.feed(ollama.as_bytes()).unwrap() {
            let _ = oacc.push_event(&ev);
        }
        let odone = oacc.finalize().unwrap();
        assert_eq!(odone.reply, "Local LLM");
        assert_eq!(odone.tool, Some(ToolCall::UiWindows));
    }
}
