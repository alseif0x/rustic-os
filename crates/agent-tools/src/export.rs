// SPDX-License-Identifier: Apache-2.0
//! Tool catalog exporters for MCP `tools/list`, OpenAI function-calling, and Anthropic tools APIs.

use alloc::string::String;
use alloc::vec;
use rustic_rbus::{JsonValue, McpId, serialize_json};

use crate::catalog::ToolSpec;

/// Renders one [`ToolSpec`] in MCP `tools/list` entry format (`name`, `description`, `inputSchema`).
pub fn tool_to_mcp_json(tool: &ToolSpec) -> JsonValue {
    JsonValue::Object(vec![
        (
            String::from("name"),
            JsonValue::Str(String::from(tool.name)),
        ),
        (
            String::from("description"),
            JsonValue::Str(String::from(tool.description)),
        ),
        (String::from("inputSchema"), tool.input_schema()),
    ])
}

/// Renders a slice of [`ToolSpec`]s as a JSON array of MCP `tools/list` tool objects.
pub fn tools_to_mcp_json(tools: &[&ToolSpec]) -> JsonValue {
    JsonValue::Array(tools.iter().map(|tool| tool_to_mcp_json(tool)).collect())
}

/// Encodes a complete MCP JSON-RPC 2.0 `tools/list` response line for `tools`.
pub fn encode_mcp_tools_list(id: &McpId, tools: &[&ToolSpec]) -> String {
    let envelope = JsonValue::Object(vec![
        (String::from("jsonrpc"), JsonValue::Str(String::from("2.0"))),
        (String::from("id"), id.to_json()),
        (
            String::from("result"),
            JsonValue::Object(vec![(String::from("tools"), tools_to_mcp_json(tools))]),
        ),
    ]);
    serialize_json(&envelope)
}

/// Renders one [`ToolSpec`] in OpenAI Chat Completions function-calling format:
/// `{ "type": "function", "function": { "name", "description", "parameters" } }`.
pub fn tool_to_openai_json(tool: &ToolSpec) -> JsonValue {
    JsonValue::Object(vec![
        (
            String::from("type"),
            JsonValue::Str(String::from("function")),
        ),
        (
            String::from("function"),
            JsonValue::Object(vec![
                (
                    String::from("name"),
                    JsonValue::Str(String::from(tool.name)),
                ),
                (
                    String::from("description"),
                    JsonValue::Str(String::from(tool.description)),
                ),
                (String::from("parameters"), tool.input_schema()),
            ]),
        ),
    ])
}

/// Renders a slice of [`ToolSpec`]s as an OpenAI function-calling `tools` JSON array.
pub fn tools_to_openai_json(tools: &[&ToolSpec]) -> JsonValue {
    JsonValue::Array(tools.iter().map(|tool| tool_to_openai_json(tool)).collect())
}

/// Renders one [`ToolSpec`] in Anthropic Messages API tool format:
/// `{ "name", "description", "input_schema" }`.
pub fn tool_to_anthropic_json(tool: &ToolSpec) -> JsonValue {
    JsonValue::Object(vec![
        (
            String::from("name"),
            JsonValue::Str(String::from(tool.name)),
        ),
        (
            String::from("description"),
            JsonValue::Str(String::from(tool.description)),
        ),
        (String::from("input_schema"), tool.input_schema()),
    ])
}

/// Renders a slice of [`ToolSpec`]s as an Anthropic Messages API `tools` JSON array.
pub fn tools_to_anthropic_json(tools: &[&ToolSpec]) -> JsonValue {
    JsonValue::Array(
        tools
            .iter()
            .map(|tool| tool_to_anthropic_json(tool))
            .collect(),
    )
}

/// Renders one [`ToolSpec`] in Gemini `functionDeclarations` format:
/// `{ "name", "description", "parameters" }`.
pub fn tool_to_gemini_json(tool: &ToolSpec) -> JsonValue {
    JsonValue::Object(vec![
        (
            String::from("name"),
            JsonValue::Str(String::from(tool.name)),
        ),
        (
            String::from("description"),
            JsonValue::Str(String::from(tool.description)),
        ),
        (String::from("parameters"), tool.input_schema()),
    ])
}

/// Renders a slice of [`ToolSpec`]s as a Gemini `tools` JSON array wrapping `functionDeclarations`.
pub fn tools_to_gemini_json(tools: &[&ToolSpec]) -> JsonValue {
    JsonValue::Array(vec![JsonValue::Object(vec![(
        String::from("functionDeclarations"),
        JsonValue::Array(tools.iter().map(|tool| tool_to_gemini_json(tool)).collect()),
    )])])
}
