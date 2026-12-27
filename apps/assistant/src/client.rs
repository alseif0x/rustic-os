// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` OpenAI-compatible Chat Completions JSON codec and URL parser
//! for `/bin/assistant.elf` (supports both OpenAI/Ollama endpoints and local TLS 1.3 fixtures).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{JsonValue, normalize_workspace_path, parse_json, serialize_json};

/// Parsed LLM provider endpoint (`https://...` or local zero-TCP `vsock://local`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointSpec {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub use_vsock: bool,
}

impl EndpointSpec {
    /// Parses `https://<host>[:<port>][<path>]` or `vsock://local` into an [`EndpointSpec`].
    pub fn parse_https_url(url: &str) -> Result<Self, &'static str> {
        let trimmed = url.trim();
        if trimmed == "vsock://local" || trimmed.starts_with("vsock://") {
            return Ok(Self {
                host: String::from("local"),
                port: 11434,
                path: String::from("/v1/chat/completions"),
                use_vsock: true,
            });
        }
        let rest = trimmed
            .strip_prefix("https://")
            .ok_or("https_url_required")?;
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/v1/chat/completions"),
        };
        if authority.is_empty() {
            return Err("missing_host");
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some(("", _)) => return Err("missing_host"),
            Some((h, p)) => {
                let parsed = p.parse::<u16>().map_err(|_| "invalid_port")?;
                if parsed == 0 {
                    return Err("invalid_port");
                }
                (h, parsed)
            }
            None => (authority, 443),
        };
        if host.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err("invalid_host");
        }
        Ok(Self {
            host: String::from(host),
            port,
            path: String::from(path),
            use_vsock: false,
        })
    }
}

/// Structured tool invocation requested by the LLM response across OS subsystems.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolCall {
    VfsList {
        path: String,
    },
    VfsRead {
        path: String,
    },
    VfsWrite {
        path: String,
        content: String,
    },
    MissionStage {
        path: String,
        content: String,
    },
    MissionDelete {
        path: String,
    },
    UiWindows,
    UiTree {
        window_id: u64,
    },
    UiAction {
        window_id: u64,
        node_id: u64,
        action: String,
        arg: String,
    },
    SysTelemetry,
    SysPowerInfo,
    PkgList,
    PkgSlots,
    EditorOpen {
        path: String,
    },
    SnapDiff {
        from: String,
    },
    IndexSearch {
        query: String,
    },
    NamedMissionStage {
        name: String,
        path: String,
        content: String,
    },
    WorkflowRun {
        name: String,
    },
}

/// Decoded LLM turn containing a human-readable reply and an optional structured tool call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantReply {
    pub reply: String,
    pub tool: Option<ToolCall>,
}

/// Encodes a minimized OpenAI-compatible `/v1/chat/completions` JSON request body.
pub fn encode_chat_request(model: &str, prompt: &str, desktop_summary: &str) -> String {
    let system_msg = JsonValue::Object(vec![
        (String::from("role"), JsonValue::Str(String::from("system"))),
        (
            String::from("content"),
            JsonValue::Str(String::from(
                "You are RusticOS Copilot. Operate strictly through RBus tools (vfs.read, vfs.write, ui.windows, ui.tree, snap.diff).",
            )),
        ),
    ]);
    let mut user_text = String::from(prompt);
    if !desktop_summary.is_empty() {
        user_text.push_str("\n[context] ");
        user_text.push_str(desktop_summary);
    }
    let user_msg = JsonValue::Object(vec![
        (String::from("role"), JsonValue::Str(String::from("user"))),
        (String::from("content"), JsonValue::Str(user_text)),
    ]);
    let body = JsonValue::Object(vec![
        (String::from("model"), JsonValue::Str(String::from(model))),
        (
            String::from("messages"),
            JsonValue::Array(vec![system_msg, user_msg]),
        ),
    ]);
    serialize_json(&body)
}

/// Parses an OpenAI-compatible `/v1/chat/completions` JSON response (supporting standard
/// `choices[0].message.tool_calls`, embedded JSON in `choices[0].message.content`, or
/// compact top-level `{reply, tool}` responses).
pub fn parse_chat_response(raw: &str) -> Result<AssistantReply, &'static str> {
    let json = parse_json(raw).map_err(|_| "invalid_json")?;

    // Standard OpenAI Chat Completions shape: `{ "choices": [ { "message": { ... } } ] }`.
    if let Some(choices) = json.get("choices").and_then(JsonValue::as_array)
        && let Some(first) = choices.first()
        && let Some(msg) = first.get("message")
    {
        let content = msg
            .get("content")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .trim();

        if let Some(tool_calls) = msg.get("tool_calls").and_then(JsonValue::as_array)
            && let Some(tc) = tool_calls.first()
            && let Some(func) = tc.get("function")
        {
            let name = func
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or("missing_tool_name")?;
            let args_json = match func.get("arguments") {
                Some(JsonValue::Str(s)) => parse_json(s).map_err(|_| "invalid_tool_args")?,
                Some(obj @ JsonValue::Object(_)) => obj.clone(),
                _ => JsonValue::Object(Vec::new()),
            };
            let tool = parse_named_tool(name, &args_json)?;
            let reply = if content.is_empty() {
                String::from(name)
            } else {
                String::from(content)
            };
            return Ok(AssistantReply {
                reply,
                tool: Some(tool),
            });
        }

        // Some compact models embed `{ "reply": ..., "tool": ... }` directly inside `content`.
        if content.starts_with('{')
            && let Ok(inner) = parse_json(content)
            && let Ok(parsed) = parse_compact_reply(&inner)
        {
            return Ok(parsed);
        }

        return Ok(AssistantReply {
            reply: String::from(content),
            tool: None,
        });
    }

    parse_compact_reply(&json)
}

fn parse_compact_reply(obj: &JsonValue) -> Result<AssistantReply, &'static str> {
    let reply = obj
        .get("reply")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim();
    let tool = if let Some(tool_obj) = obj.get("tool") {
        let name = tool_obj
            .get("name")
            .and_then(JsonValue::as_str)
            .ok_or("missing_tool_name")?;
        Some(parse_named_tool(name, tool_obj)?)
    } else {
        None
    };
    if reply.is_empty() && tool.is_none() {
        return Err("empty_assistant_response");
    }
    Ok(AssistantReply {
        reply: String::from(reply),
        tool,
    })
}

pub(crate) fn parse_named_tool(name: &str, args: &JsonValue) -> Result<ToolCall, &'static str> {
    match name {
        "vfs_list" | "vfs.list" => {
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .unwrap_or("/work");
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            Ok(ToolCall::VfsList { path })
        }
        "vfs_read" | "vfs.read" => {
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_path")?;
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            Ok(ToolCall::VfsRead { path })
        }
        "vfs_write" | "vfs.write" => {
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_path")?;
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            let content = args
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or("missing_content")?;
            Ok(ToolCall::VfsWrite {
                path,
                content: String::from(content),
            })
        }
        "mission_stage" | "mission.step" | "mission_write" | "mission.write" => {
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_path")?;
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            let op = args
                .get("op")
                .and_then(JsonValue::as_str)
                .unwrap_or("write");
            if op == "delete" {
                return Ok(ToolCall::MissionDelete { path });
            }
            let content = args
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or("missing_content")?;
            Ok(ToolCall::MissionStage {
                path,
                content: String::from(content),
            })
        }
        "mission_delete" | "mission.delete" => {
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_path")?;
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            Ok(ToolCall::MissionDelete { path })
        }
        "ui_windows" | "ui.windows" => Ok(ToolCall::UiWindows),
        "ui_tree" | "ui.tree" => {
            let window_id = args
                .get("window_id")
                .and_then(JsonValue::as_u64)
                .filter(|&id| id > 0)
                .ok_or("missing_window_id")?;
            Ok(ToolCall::UiTree { window_id })
        }
        "ui_action" | "ui.action" => {
            let window_id = args
                .get("window_id")
                .and_then(JsonValue::as_u64)
                .filter(|&id| id > 0)
                .ok_or("missing_window_id")?;
            let node_id = args
                .get("node_id")
                .and_then(JsonValue::as_u64)
                .ok_or("missing_node_id")?;
            let action = args
                .get("action")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("missing_action")?;
            let arg = args.get("arg").and_then(JsonValue::as_str).unwrap_or("");
            Ok(ToolCall::UiAction {
                window_id,
                node_id,
                action: String::from(action),
                arg: String::from(arg),
            })
        }
        "sys_telemetry" | "sys.telemetry" => Ok(ToolCall::SysTelemetry),
        "sys_power_info" | "sys.power_info" | "sys_power" => Ok(ToolCall::SysPowerInfo),
        "pkg_list" | "pkg.list" => Ok(ToolCall::PkgList),
        "pkg_slots" | "pkg.slots" => Ok(ToolCall::PkgSlots),
        "editor_open" | "sys.open_file" => {
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_path")?;
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            Ok(ToolCall::EditorOpen { path })
        }
        "snap_diff" | "snap.diff" => {
            let from = args
                .get("from")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("missing_from")?;
            Ok(ToolCall::SnapDiff {
                from: String::from(from),
            })
        }
        "index_search" | "index.search" => {
            let query = args
                .get("query")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("missing_query")?;
            Ok(ToolCall::IndexSearch {
                query: String::from(query),
            })
        }
        "branch_write" | "branch.write" => {
            let name = args
                .get("name")
                .or_else(|| args.get("branch"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("missing_mission_name")?;
            let raw = args
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("missing_path")?;
            let path = normalize_workspace_path(raw).map_err(|_| "invalid_path")?;
            let content = args
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or("missing_content")?;
            Ok(ToolCall::NamedMissionStage {
                name: String::from(name),
                path,
                content: String::from(content),
            })
        }
        "workflow_run" | "workflow.run" => {
            let wf_name = args
                .get("name")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .ok_or("missing_workflow_name")?;
            Ok(ToolCall::WorkflowRun {
                name: String::from(wf_name),
            })
        }
        _ => Err("unsupported_tool"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_endpoints_and_rejects_plaintext_or_malformed() {
        let ep =
            EndpointSpec::parse_https_url("https://fixture.rustic.test:8443/v1/chat/completions")
                .unwrap();
        assert_eq!(ep.host, "fixture.rustic.test");
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.path, "/v1/chat/completions");

        let def = EndpointSpec::parse_https_url("https://api.example.com").unwrap();
        assert_eq!(def.port, 443);
        assert_eq!(def.path, "/v1/chat/completions");

        assert!(EndpointSpec::parse_https_url("http://insecure.test/v1").is_err());
        assert!(EndpointSpec::parse_https_url("https://:443/v1").is_err());
    }

    #[test]
    fn parses_openai_tool_calls_and_plain_replies() {
        let openai_tool = r#"{
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Updating welcome note safely.",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "vfs.write",
                            "arguments": "{\"path\":\"/work/welcome.txt\",\"content\":\"Updated by Copilot\\n\"}"
                        }
                    }]
                }
            }]
        }"#;
        let parsed = parse_chat_response(openai_tool).unwrap();
        assert_eq!(parsed.reply, "Updating welcome note safely.");
        assert_eq!(
            parsed.tool,
            Some(ToolCall::VfsWrite {
                path: String::from("/work/welcome.txt"),
                content: String::from("Updated by Copilot\n"),
            })
        );

        let plain = r#"{"choices":[{"message":{"role":"assistant","content":"Hello!"}}]}"#;
        let parsed_plain = parse_chat_response(plain).unwrap();
        assert_eq!(parsed_plain.reply, "Hello!");
        assert_eq!(parsed_plain.tool, None);

        let req_json = encode_chat_request("rustic-local", "Summarize /work", "2 windows");
        let decoded = parse_json(&req_json).unwrap();
        assert_eq!(
            decoded.get("model").and_then(JsonValue::as_str),
            Some("rustic-local")
        );
    }
}
