// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` + `alloc` MCP JSON-RPC 2.0 edge translator.
//!
//! MCP lives strictly at the external edge (`ADR-0006`): this module parses classic
//! (`2024-11-05`, `2025-11-25`) and modern (`2026-07-28` `server/discover`) MCP JSON-RPC 2.0
//! frames, handles `notifications/cancelled`, translates typed requests/responses, and never
//! grants ambient authority.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::codec::MAX_VALUE_DEPTH;
use crate::error::RBusError;
use crate::json::{JsonValue, parse_json, serialize_json};
use crate::schema::ServiceDesc;
use crate::wire::{CallRequest, CallResponse, Value};

/// Classic MCP `2024-11-05` protocol version.
pub const MCP_PROTOCOL_VERSION_2024_11_05: &str = "2024-11-05";
/// Classic MCP `2025-11-25` protocol version (default negotiated by `initialize`).
pub const MCP_PROTOCOL_VERSION_2025_11_25: &str = "2025-11-25";
/// Modern MCP `2026-07-28` protocol version (`server/discover`).
pub const MCP_PROTOCOL_VERSION_2026_07_28: &str = "2026-07-28";
/// Default MCP protocol version advertised during classic `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = MCP_PROTOCOL_VERSION_2025_11_25;
/// Ordered list of all MCP protocol versions supported by RusticOS (`server/discover`).
pub const MCP_SUPPORTED_VERSIONS: [&str; 3] = [
    MCP_PROTOCOL_VERSION_2026_07_28,
    MCP_PROTOCOL_VERSION_2025_11_25,
    MCP_PROTOCOL_VERSION_2024_11_05,
];
/// Default `ttlMs` advertised in `server/discover` `DiscoverResult`.
pub const MCP_DEFAULT_DISCOVER_TTL_MS: u64 = 60_000;
/// Default `cacheScope` advertised in `server/discover` `DiscoverResult`.
pub const MCP_DEFAULT_DISCOVER_CACHE_SCOPE: &str = "private";
/// Default server instructions advertised in `server/discover` `DiscoverResult`.
pub const MCP_DEFAULT_INSTRUCTIONS: &str = "RusticOS isolated mission agent server. All file edits occur inside RusticFS mission branches until human-approved.";

/// Standard JSON-RPC 2.0 parse error code.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
/// Standard JSON-RPC 2.0 invalid request error code.
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
/// Standard JSON-RPC 2.0 method not found error code.
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
/// Standard JSON-RPC 2.0 invalid params error code.
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
/// Standard JSON-RPC 2.0 internal error code.
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;

/// JSON-RPC 2.0 request/response correlation identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum McpId {
    Int(i64),
    Str(String),
    Null,
}

impl McpId {
    /// Converts this identifier into a [`JsonValue`].
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Int(n) => JsonValue::Int(*n),
            Self::Str(s) => JsonValue::Str(s.clone()),
            Self::Null => JsonValue::Null,
        }
    }
}

/// Decoded MCP JSON-RPC 2.0 request or notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum McpRequest {
    Initialize {
        id: McpId,
        protocol_version: Option<String>,
        client_name: Option<String>,
        client_version: Option<String>,
        requested_scope: Option<String>,
        rai_mode: Option<String>,
    },
    ServerDiscover {
        id: McpId,
        protocol_version: Option<String>,
        client_name: Option<String>,
        client_version: Option<String>,
        requested_scope: Option<String>,
        rai_mode: Option<String>,
    },
    NotificationsInitialized,
    NotificationsCancelled {
        request_id: McpId,
        reason: Option<String>,
    },
    NotificationsExit,
    Pair {
        id: McpId,
        client_name: Option<String>,
        scope: String,
        ttl_ms: Option<u64>,
    },
    Ping {
        id: McpId,
    },
    ToolsList {
        id: McpId,
    },
    ToolsCall {
        id: McpId,
        name: String,
        arguments: JsonValue,
    },
    ResourcesList {
        id: McpId,
    },
    ResourcesRead {
        id: McpId,
        uri: String,
    },
}

/// Structured error returned when parsing or validating an incoming MCP JSON-RPC line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpParseError {
    pub id: McpId,
    pub code: i64,
    pub message: String,
}

impl McpParseError {
    /// Encodes this parse error directly into a JSON-RPC 2.0 error response string.
    pub fn to_jsonrpc_error(&self) -> String {
        encode_jsonrpc_error(&self.id, self.code, &self.message)
    }
}

impl fmt::Display for McpParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "json-rpc error {}: {}", self.code, self.message)
    }
}

impl core::error::Error for McpParseError {}

/// Negotiates a classic `initialize` protocol version (`"2025-11-25"` or `"2024-11-05"`),
/// echoing a supported requested version back and defaulting to `"2025-11-25"`.
pub fn negotiate_initialize_version(requested: Option<&str>) -> &'static str {
    match requested {
        Some(MCP_PROTOCOL_VERSION_2024_11_05) => MCP_PROTOCOL_VERSION_2024_11_05,
        Some(MCP_PROTOCOL_VERSION_2025_11_25) => MCP_PROTOCOL_VERSION_2025_11_25,
        _ => MCP_PROTOCOL_VERSION_2025_11_25,
    }
}

fn parse_request_id_field(val: &JsonValue) -> Option<McpId> {
    match val {
        JsonValue::Int(n) => Some(McpId::Int(*n)),
        JsonValue::Str(s) if !s.is_empty() => Some(McpId::Str(s.clone())),
        _ => None,
    }
}

fn extract_optional_str(
    parent: Option<&JsonValue>,
    key: &str,
    id: &McpId,
    err_msg: &str,
) -> Result<Option<String>, McpParseError> {
    match parent.and_then(|p| p.get(key)) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(McpParseError {
            id: id.clone(),
            code: JSONRPC_INVALID_PARAMS,
            message: String::from(err_msg),
        }),
    }
}

fn extract_client_info(info: Option<&JsonValue>) -> (Option<String>, Option<String>) {
    let Some(obj) = info.filter(|v| v.as_object().is_some()) else {
        return (None, None);
    };
    let name = obj
        .get("name")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let version = obj
        .get("version")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    (name, version)
}

fn extract_requested_scope(params: Option<&JsonValue>) -> Option<String> {
    params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.rusticos/requestedScope"))
        .and_then(JsonValue::as_str)
        .or_else(|| {
            params
                .and_then(|p| p.get("requestedScope"))
                .and_then(JsonValue::as_str)
        })
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn extract_rai_mode(params: Option<&JsonValue>) -> Option<String> {
    let raw = params
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.rusticos/raiMode"))
        .and_then(JsonValue::as_str)
        .or_else(|| {
            params
                .and_then(|p| p.get("raiMode"))
                .and_then(JsonValue::as_str)
        })?;
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "progressive" | "summary" => Some(normalized),
        _ => None,
    }
}

/// Parses one JSON-RPC 2.0 line into a strongly typed [`McpRequest`].
pub fn parse_mcp_line(line: &str) -> Result<McpRequest, McpParseError> {
    let root = parse_json(line).map_err(|err| McpParseError {
        id: McpId::Null,
        code: JSONRPC_PARSE_ERROR,
        message: format!("parse error: {err}"),
    })?;

    if root.as_object().is_none() {
        return Err(McpParseError {
            id: McpId::Null,
            code: JSONRPC_INVALID_REQUEST,
            message: String::from("request must be a JSON object"),
        });
    }

    let (id, has_id) = match root.get("id") {
        None => (McpId::Null, false),
        Some(JsonValue::Int(n)) => (McpId::Int(*n), true),
        Some(JsonValue::Str(s)) => (McpId::Str(s.clone()), true),
        Some(JsonValue::Null) => (McpId::Null, true),
        Some(_) => {
            return Err(McpParseError {
                id: McpId::Null,
                code: JSONRPC_INVALID_REQUEST,
                message: String::from("id must be integer, string, or null"),
            });
        }
    };

    if root.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
        return Err(McpParseError {
            id,
            code: JSONRPC_INVALID_REQUEST,
            message: String::from("missing or unsupported jsonrpc version"),
        });
    }

    let Some(method) = root.get("method").and_then(JsonValue::as_str) else {
        return Err(McpParseError {
            id,
            code: JSONRPC_INVALID_REQUEST,
            message: String::from("missing or invalid method"),
        });
    };

    let params = root.get("params");

    match method {
        "notifications/initialized" => return Ok(McpRequest::NotificationsInitialized),
        "notifications/exit" => return Ok(McpRequest::NotificationsExit),
        "notifications/cancelled" => {
            let Some(p) = params.filter(|v| v.as_object().is_some()) else {
                return Err(McpParseError {
                    id: McpId::Null,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("notifications/cancelled requires params object"),
                });
            };
            let Some(request_id) = p.get("requestId").and_then(parse_request_id_field) else {
                return Err(McpParseError {
                    id: McpId::Null,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from(
                        "notifications/cancelled requires integer or string requestId",
                    ),
                });
            };
            let reason = p
                .get("reason")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            return Ok(McpRequest::NotificationsCancelled { request_id, reason });
        }
        _ => {}
    }

    if !has_id {
        return Err(McpParseError {
            id: McpId::Null,
            code: JSONRPC_INVALID_REQUEST,
            message: String::from("request requires an id field"),
        });
    }

    match method {
        "initialize" => {
            if params.is_some_and(|p| p.as_object().is_none()) {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("initialize params must be an object"),
                });
            }
            let protocol_version = extract_optional_str(
                params,
                "protocolVersion",
                &id,
                "initialize protocolVersion must be a string",
            )?;
            let (client_name, client_version) =
                extract_client_info(params.and_then(|p| p.get("clientInfo")));
            let requested_scope = extract_requested_scope(params);
            let rai_mode = extract_rai_mode(params);
            Ok(McpRequest::Initialize {
                id,
                protocol_version,
                client_name,
                client_version,
                requested_scope,
                rai_mode,
            })
        }
        "server/discover" => {
            if params.is_some_and(|p| p.as_object().is_none()) {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("server/discover params must be an object"),
                });
            }
            let protocol_version = extract_optional_str(
                params,
                "protocolVersion",
                &id,
                "server/discover protocolVersion must be a string",
            )?;
            let meta_client = params
                .and_then(|p| p.get("_meta"))
                .and_then(|m| m.get("io.modelcontextprotocol/clientInfo"));
            let fallback_client = params.and_then(|p| p.get("clientInfo"));
            let (client_name, client_version) =
                extract_client_info(meta_client.or(fallback_client));
            let requested_scope = extract_requested_scope(params);
            let rai_mode = extract_rai_mode(params);
            Ok(McpRequest::ServerDiscover {
                id,
                protocol_version,
                client_name,
                client_version,
                requested_scope,
                rai_mode,
            })
        }
        "rustic/pair" => {
            let Some(p) = params.filter(|v| v.as_object().is_some()) else {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("rustic/pair requires params object"),
                });
            };
            let Some(scope) = p
                .get("scope")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
            else {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("rustic/pair requires non-empty string scope"),
                });
            };
            let client_name = p
                .get("clientName")
                .or_else(|| p.get("client_name"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let ttl_ms = match p.get("ttlMs").or_else(|| p.get("ttl_ms")) {
                None | Some(JsonValue::Null) => None,
                Some(v) => Some(v.as_u64().ok_or_else(|| McpParseError {
                    id: id.clone(),
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("rustic/pair ttlMs must be a non-negative integer"),
                })?),
            };
            Ok(McpRequest::Pair {
                id,
                client_name,
                scope: String::from(scope),
                ttl_ms,
            })
        }
        "ping" => Ok(McpRequest::Ping { id }),
        "tools/list" => Ok(McpRequest::ToolsList { id }),
        "tools/call" => {
            let Some(p) = params.filter(|v| v.as_object().is_some()) else {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("tools/call requires params object"),
                });
            };
            let Some(name) = p.get("name").and_then(JsonValue::as_str) else {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("tools/call requires string name"),
                });
            };
            if name.is_empty() {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("tools/call name must not be empty"),
                });
            }
            let arguments = match p.get("arguments") {
                None => JsonValue::Object(Vec::new()),
                Some(arg @ JsonValue::Object(_)) => arg.clone(),
                Some(_) => {
                    return Err(McpParseError {
                        id,
                        code: JSONRPC_INVALID_PARAMS,
                        message: String::from("tools/call arguments must be a JSON object"),
                    });
                }
            };
            Ok(McpRequest::ToolsCall {
                id,
                name: String::from(name),
                arguments,
            })
        }
        "resources/list" => Ok(McpRequest::ResourcesList { id }),
        "resources/read" => {
            let Some(p) = params.filter(|v| v.as_object().is_some()) else {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("resources/read requires params object"),
                });
            };
            let Some(uri) = p.get("uri").and_then(JsonValue::as_str) else {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("resources/read requires string uri"),
                });
            };
            if uri.is_empty() {
                return Err(McpParseError {
                    id,
                    code: JSONRPC_INVALID_PARAMS,
                    message: String::from("resources/read uri must not be empty"),
                });
            }
            Ok(McpRequest::ResourcesRead {
                id,
                uri: String::from(uri),
            })
        }
        _ => Err(McpParseError {
            id,
            code: JSONRPC_METHOD_NOT_FOUND,
            message: format!("method not found: {method}"),
        }),
    }
}

/// Encodes an MCP `initialize` JSON-RPC 2.0 success response using the default negotiated
/// classic protocol version (`"2025-11-25"`).
pub fn encode_initialize_result(id: &McpId, server_name: &str, server_version: &str) -> String {
    encode_initialize_result_for_version(id, None, server_name, server_version)
}

/// Encodes an MCP `initialize` JSON-RPC 2.0 success response, negotiating `requested_version`
/// against supported classic versions (`"2025-11-25"` and `"2024-11-05"`, default `"2025-11-25"`).
pub fn encode_initialize_result_for_version(
    id: &McpId,
    requested_version: Option<&str>,
    server_name: &str,
    server_version: &str,
) -> String {
    encode_initialize_result_with_rai(id, requested_version, server_name, server_version, None)
}

/// Encodes an MCP `initialize` JSON-RPC 2.0 success response with optional additive
/// `_meta["io.rusticos/rai"]` session metadata for opt-in `rai/v1` clients.
///
/// When `rai_meta` is `None`, the emitted JSON is byte-for-byte identical to classic MCP.
pub fn encode_initialize_result_with_rai(
    id: &McpId,
    requested_version: Option<&str>,
    server_name: &str,
    server_version: &str,
    rai_meta: Option<JsonValue>,
) -> String {
    let negotiated = negotiate_initialize_version(requested_version);
    let mut fields = vec![
        (
            String::from("protocolVersion"),
            JsonValue::Str(String::from(negotiated)),
        ),
        (
            String::from("capabilities"),
            JsonValue::Object(vec![
                (
                    String::from("tools"),
                    JsonValue::Object(vec![(String::from("listChanged"), JsonValue::Bool(false))]),
                ),
                (String::from("resources"), JsonValue::Object(Vec::new())),
            ]),
        ),
        (
            String::from("serverInfo"),
            JsonValue::Object(vec![
                (
                    String::from("name"),
                    JsonValue::Str(String::from(server_name)),
                ),
                (
                    String::from("version"),
                    JsonValue::Str(String::from(server_version)),
                ),
            ]),
        ),
    ];
    if let Some(val) = rai_meta {
        fields.push((
            String::from("_meta"),
            JsonValue::Object(vec![(String::from("io.rusticos/rai"), val)]),
        ));
    }
    encode_jsonrpc_result(id, JsonValue::Object(fields))
}

/// Encodes a modern MCP `2026-07-28` `server/discover` JSON-RPC 2.0 `DiscoverResult`.
pub fn encode_discover_result(
    id: &McpId,
    server_name: &str,
    server_version: &str,
    instructions: &str,
    ttl_ms: u64,
    cache_scope: &str,
) -> String {
    encode_discover_result_with_rai(
        id,
        server_name,
        server_version,
        instructions,
        ttl_ms,
        cache_scope,
        None,
    )
}

/// Encodes a modern MCP `2026-07-28` `server/discover` `DiscoverResult` with optional additive
/// `_meta["io.rusticos/rai"]` session metadata for opt-in `rai/v1` clients.
///
/// When `rai_meta` is `None`, the emitted JSON is byte-for-byte identical to classic MCP.
pub fn encode_discover_result_with_rai(
    id: &McpId,
    server_name: &str,
    server_version: &str,
    instructions: &str,
    ttl_ms: u64,
    cache_scope: &str,
    rai_meta: Option<JsonValue>,
) -> String {
    let versions = MCP_SUPPORTED_VERSIONS
        .iter()
        .map(|v| JsonValue::Str(String::from(*v)))
        .collect();
    let mut meta_entries = vec![(
        String::from("io.modelcontextprotocol/serverInfo"),
        JsonValue::Object(vec![
            (
                String::from("name"),
                JsonValue::Str(String::from(server_name)),
            ),
            (
                String::from("version"),
                JsonValue::Str(String::from(server_version)),
            ),
        ]),
    )];
    if let Some(val) = rai_meta {
        meta_entries.push((String::from("io.rusticos/rai"), val));
    }
    let result = JsonValue::Object(vec![
        (
            String::from("resultType"),
            JsonValue::Str(String::from("complete")),
        ),
        (
            String::from("supportedVersions"),
            JsonValue::Array(versions),
        ),
        (
            String::from("capabilities"),
            JsonValue::Object(vec![(
                String::from("tools"),
                JsonValue::Object(vec![(String::from("listChanged"), JsonValue::Bool(false))]),
            )]),
        ),
        (String::from("_meta"), JsonValue::Object(meta_entries)),
        (
            String::from("instructions"),
            JsonValue::Str(String::from(instructions)),
        ),
        (String::from("ttlMs"), u64_to_json(ttl_ms)),
        (
            String::from("cacheScope"),
            JsonValue::Str(String::from(cache_scope)),
        ),
    ]);
    encode_jsonrpc_result(id, result)
}

/// Encodes an MCP `ping` JSON-RPC 2.0 success response.
pub fn encode_ping_result(id: &McpId) -> String {
    encode_jsonrpc_result(id, JsonValue::Object(Vec::new()))
}

/// Encodes an MCP `tools/list` response from `RBus` [`ServiceDesc`] metadata.
///
/// Each `(service, action)` pair is exposed as `<service>.<action>` with a JSON Schema
/// `inputSchema` derived from its [`crate::schema::ParamDesc`] list.
pub fn encode_tools_list_result(id: &McpId, services: &[ServiceDesc]) -> String {
    let mut tools = Vec::new();
    for service in services {
        for action in &service.actions {
            let tool_name = format!("{}.{}", service.name, action.name);
            let mut properties = Vec::with_capacity(action.params.len());
            let mut required = Vec::new();

            for param in &action.params {
                let prop_schema = JsonValue::Object(vec![
                    (
                        String::from("type"),
                        JsonValue::Str(String::from(param.kind.json_schema_type())),
                    ),
                    (
                        String::from("description"),
                        JsonValue::Str(param.description.clone()),
                    ),
                ]);
                properties.push((param.name.clone(), prop_schema));
                if param.required {
                    required.push(JsonValue::Str(param.name.clone()));
                }
            }

            let input_schema = JsonValue::Object(vec![
                (String::from("type"), JsonValue::Str(String::from("object"))),
                (String::from("properties"), JsonValue::Object(properties)),
                (String::from("required"), JsonValue::Array(required)),
            ]);

            let tool = JsonValue::Object(vec![
                (String::from("name"), JsonValue::Str(tool_name)),
                (
                    String::from("description"),
                    JsonValue::Str(action.description.clone()),
                ),
                (String::from("inputSchema"), input_schema),
            ]);
            tools.push(tool);
        }
    }

    let result = JsonValue::Object(vec![(String::from("tools"), JsonValue::Array(tools))]);
    encode_jsonrpc_result(id, result)
}

/// Encodes an `RBus` [`CallResponse`] into an MCP `tools/call` JSON-RPC 2.0 response.
///
/// Structured response details (including `audit_seq`, optional `new_version`, and payload)
/// are serialized as JSON inside the text content block, with `"isError": true` set for
/// every non-`Ok` status (`Denied`, `Revoked`, `Conflict`, `Expired`, `ConfirmationRequired`, etc.).
pub fn encode_tool_call_result(id: &McpId, response: &CallResponse) -> String {
    let is_error = response.status.is_err();
    let mut body = Vec::new();
    match response.status {
        Ok(()) => {
            body.push((String::from("ok"), JsonValue::Bool(true)));
        }
        Err(err) => {
            body.push((String::from("ok"), JsonValue::Bool(false)));
            body.push((
                String::from("error"),
                JsonValue::Str(String::from(err.as_str())),
            ));
            body.push((String::from("code"), JsonValue::Int(i64::from(err.code()))));
            body.push((String::from("message"), JsonValue::Str(format!("{err}"))));
        }
    }
    body.push((String::from("audit_seq"), u64_to_json(response.audit_seq)));
    if let Some(version) = response.new_version {
        body.push((String::from("new_version"), u64_to_json(version)));
    }
    body.push((String::from("payload"), value_to_json(&response.payload)));

    let content_text = serialize_json(&JsonValue::Object(body));
    let content_item = JsonValue::Object(vec![
        (String::from("type"), JsonValue::Str(String::from("text"))),
        (String::from("text"), JsonValue::Str(content_text)),
    ]);

    let result = JsonValue::Object(vec![
        (
            String::from("content"),
            JsonValue::Array(vec![content_item]),
        ),
        (String::from("isError"), JsonValue::Bool(is_error)),
    ]);
    encode_jsonrpc_result(id, result)
}

/// Encodes a structured cancelled MCP `tools/call` response when aborted by
/// `notifications/cancelled`.
pub fn encode_tool_call_cancelled_result(
    id: &McpId,
    tool_name: &str,
    reason: Option<&str>,
) -> String {
    let body = JsonValue::Object(vec![
        (String::from("ok"), JsonValue::Bool(false)),
        (String::from("cancelled"), JsonValue::Bool(true)),
        (
            String::from("error"),
            JsonValue::Str(String::from("cancelled")),
        ),
        (
            String::from("tool"),
            JsonValue::Str(String::from(tool_name)),
        ),
        (
            String::from("reason"),
            reason.map_or(JsonValue::Null, |r| JsonValue::Str(String::from(r))),
        ),
    ]);
    let content_item = JsonValue::Object(vec![
        (String::from("type"), JsonValue::Str(String::from("text"))),
        (String::from("text"), JsonValue::Str(serialize_json(&body))),
    ]);
    let result = JsonValue::Object(vec![
        (
            String::from("content"),
            JsonValue::Array(vec![content_item]),
        ),
        (String::from("isError"), JsonValue::Bool(true)),
    ]);
    encode_jsonrpc_result(id, result)
}

/// Encodes a JSON-RPC 2.0 success response frame wrapping `result`.
pub fn encode_jsonrpc_result(id: &McpId, result: JsonValue) -> String {
    let envelope = JsonValue::Object(vec![
        (String::from("jsonrpc"), JsonValue::Str(String::from("2.0"))),
        (String::from("id"), id.to_json()),
        (String::from("result"), result),
    ]);
    serialize_json(&envelope)
}

/// Encodes a JSON-RPC 2.0 error response frame.
pub fn encode_jsonrpc_error(id: &McpId, code: i64, message: &str) -> String {
    let envelope = JsonValue::Object(vec![
        (String::from("jsonrpc"), JsonValue::Str(String::from("2.0"))),
        (String::from("id"), id.to_json()),
        (
            String::from("error"),
            JsonValue::Object(vec![
                (String::from("code"), JsonValue::Int(code)),
                (
                    String::from("message"),
                    JsonValue::Str(String::from(message)),
                ),
            ]),
        ),
    ]);
    serialize_json(&envelope)
}

/// Translates an MCP `tools/call` invocation (`<service>.<action>` + JSON object arguments)
/// into a typed `RBus` [`CallRequest`].
///
/// Extracts envelope fields `resource` (falling back to `path`), `expected_version` and
/// `idempotency_key`, drops `confirmed`, and forwards all service arguments cleanly.
pub fn mcp_tool_call_to_rbus(name: &str, arguments: &JsonValue) -> Result<CallRequest, RBusError> {
    let (service, action) = name.split_once('.').ok_or(RBusError::Invalid)?;
    if service.is_empty()
        || action.is_empty()
        || action.contains('.')
        || !is_clean_ident(service)
        || !is_clean_ident(action)
    {
        return Err(RBusError::Invalid);
    }

    let entries = arguments.as_object().ok_or(RBusError::Invalid)?;

    let mut explicit_resource: Option<String> = None;
    let mut fallback_path: Option<String> = None;
    let mut expected_version: Option<u64> = None;
    let mut idempotency_key: Option<u64> = None;
    let mut args = Vec::new();

    for (key, val) in entries {
        match key.as_str() {
            "resource" => {
                let res = val.as_str().ok_or(RBusError::Invalid)?;
                explicit_resource = Some(String::from(res));
            }
            "expected_version" => match val {
                JsonValue::Null => expected_version = None,
                _ => {
                    expected_version = Some(val.as_u64().ok_or(RBusError::Invalid)?);
                }
            },
            "idempotency_key" => match val {
                JsonValue::Null => idempotency_key = None,
                _ => {
                    idempotency_key = Some(val.as_u64().ok_or(RBusError::Invalid)?);
                }
            },
            // A model cannot confirm its own call; only an approved ticket does.
            "confirmed" => {}
            "path" => {
                let path = val.as_str().ok_or(RBusError::Invalid)?;
                fallback_path = Some(String::from(path));
                args.push((key.clone(), Value::Str(String::from(path))));
            }
            _ => {
                args.push((key.clone(), json_to_value(val)?));
            }
        }
    }

    let resource = explicit_resource.or(fallback_path).unwrap_or_default();

    Ok(CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource,
        args,
        expected_version,
        idempotency_key,
        confirmed: false,
    })
}

/// Converts an `RBus` [`Value`] into a [`JsonValue`] for edge MCP responses.
pub fn value_to_json(value: &Value) -> JsonValue {
    match value {
        Value::Null => JsonValue::Null,
        Value::Bool(b) => JsonValue::Bool(*b),
        Value::U64(n) => u64_to_json(*n),
        Value::Str(s) => JsonValue::Str(s.clone()),
        Value::Bytes(bytes) => JsonValue::Str(encode_hex(bytes)),
        Value::List(items) => JsonValue::Array(items.iter().map(value_to_json).collect()),
        Value::Map(entries) => JsonValue::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), value_to_json(v)))
                .collect(),
        ),
    }
}

/// Converts a [`JsonValue`] into an `RBus` [`Value`] with strict nesting bounds.
pub fn json_to_value(value: &JsonValue) -> Result<Value, RBusError> {
    json_to_value_inner(value, 0)
}

fn json_to_value_inner(value: &JsonValue, depth: usize) -> Result<Value, RBusError> {
    match value {
        JsonValue::Null => Ok(Value::Null),
        JsonValue::Bool(b) => Ok(Value::Bool(*b)),
        JsonValue::Int(n) => u64::try_from(*n)
            .map(Value::U64)
            .map_err(|_| RBusError::Invalid),
        JsonValue::Str(s) => Ok(Value::Str(s.clone())),
        JsonValue::Array(items) => {
            let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
            if next_depth > MAX_VALUE_DEPTH {
                return Err(RBusError::TooLarge);
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_value_inner(item, next_depth)?);
            }
            Ok(Value::List(out))
        }
        JsonValue::Object(entries) => {
            let next_depth = depth.checked_add(1).ok_or(RBusError::TooLarge)?;
            if next_depth > MAX_VALUE_DEPTH {
                return Err(RBusError::TooLarge);
            }
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                out.push((k.clone(), json_to_value_inner(v, next_depth)?));
            }
            Ok(Value::Map(out))
        }
    }
}

fn u64_to_json(n: u64) -> JsonValue {
    match i64::try_from(n) {
        Ok(signed) => JsonValue::Int(signed),
        Err(_) => JsonValue::Str(format!("{n}")),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn is_clean_ident(s: &str) -> bool {
    s.chars()
        .all(|ch| (ch as u32) > 0x1F && ch != '\x7F' && !ch.is_whitespace())
}
