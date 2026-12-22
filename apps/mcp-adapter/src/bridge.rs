// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` MCP JSON-RPC 2.0 edge bridge and bounded line framer.
//!
//! Translates external newline-delimited MCP JSON-RPC 2.0 frames into typed
//! `RBus` discovery and call requests without holding any local authority,
//! device capability, or direct VFS handle (`ADR-0006`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_rbus::{
    CallRequest, CallResponse, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR, JsonValue, McpId, McpRequest, RBusError,
    ServiceDesc, Value, encode_initialize_result, encode_jsonrpc_error, encode_ping_result,
    encode_tool_call_result, encode_tools_list_result, mcp_tool_call_to_rbus, parse_mcp_line,
    serialize_json,
};

/// Server name advertised in MCP `initialize` responses.
pub const SERVER_NAME: &str = "rusticos-mcp";
/// Server version advertised in MCP `initialize` responses.
pub const SERVER_VERSION: &str = "0.1.0";
/// Maximum byte length accepted for a single incoming JSON-RPC line.
pub const MAX_LINE_BYTES: usize = 32_768;

/// Abstract `RBus` bridge consumed by [`handle_mcp_line`].
///
/// Implemented by `RBusClient` on Ring-3 guests and by deterministic mocks in
/// host unit tests.
pub trait RBusBridge {
    fn list(&mut self) -> Result<Vec<String>, RBusError>;
    fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError>;
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
}

/// Framing error produced when an incoming byte stream carries malformed UTF-8
/// or exceeds [`MAX_LINE_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineFrameError {
    InvalidUtf8,
    LineTooLong,
}

impl LineFrameError {
    /// Encodes this framing error as a JSON-RPC 2.0 error response line.
    pub fn to_jsonrpc_error(self) -> String {
        match self {
            Self::InvalidUtf8 => {
                encode_jsonrpc_error(&McpId::Null, JSONRPC_PARSE_ERROR, "invalid UTF-8 input")
            }
            Self::LineTooLong => encode_jsonrpc_error(
                &McpId::Null,
                JSONRPC_INVALID_REQUEST,
                "request line exceeds maximum length",
            ),
        }
    }
}

/// Bounded incremental newline-delimited UTF-8 line framer.
#[derive(Clone, Debug)]
pub struct LineFramer {
    buf: Vec<u8>,
    discarding: bool,
    max_line_bytes: usize,
}

impl Default for LineFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl LineFramer {
    /// Creates a framer enforcing [`MAX_LINE_BYTES`].
    pub const fn new() -> Self {
        Self::with_limit(MAX_LINE_BYTES)
    }

    /// Creates a framer with an explicit per-line byte bound.
    pub const fn with_limit(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            discarding: false,
            max_line_bytes,
        }
    }

    /// Feeds raw transport bytes and returns all completed lines or framing errors.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Result<String, LineFrameError>> {
        let mut completed = Vec::new();
        for &b in bytes {
            if self.discarding {
                if b == b'\n' {
                    self.discarding = false;
                }
                continue;
            }
            if b == b'\n' {
                let mut raw = core::mem::take(&mut self.buf);
                if raw.last() == Some(&b'\r') {
                    raw.pop();
                }
                match String::from_utf8(raw) {
                    Ok(line) => completed.push(Ok(line)),
                    Err(_) => completed.push(Err(LineFrameError::InvalidUtf8)),
                }
            } else if self.buf.len() >= self.max_line_bytes {
                self.buf.clear();
                self.discarding = true;
                completed.push(Err(LineFrameError::LineTooLong));
            } else {
                self.buf.push(b);
            }
        }
        completed
    }
}

/// Processes one newline-delimited MCP JSON-RPC 2.0 request line through `rbus`.
///
/// Returns `None` for blank keepalive lines and JSON-RPC notifications (such as
/// `notifications/initialized`) that require no response frame.
pub fn handle_mcp_line(line: &str, rbus: &mut impl RBusBridge) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let request = match parse_mcp_line(trimmed) {
        Ok(req) => req,
        Err(err) => return Some(err.to_jsonrpc_error()),
    };

    match request {
        McpRequest::Initialize { id, .. } => {
            Some(encode_initialize_result(&id, SERVER_NAME, SERVER_VERSION))
        }
        McpRequest::NotificationsInitialized => None,
        McpRequest::Ping { id } => Some(encode_ping_result(&id)),
        McpRequest::ToolsList { id } => {
            let services = match rbus.list() {
                Ok(list) => list,
                Err(err) => {
                    return Some(encode_jsonrpc_error(
                        &id,
                        JSONRPC_INTERNAL_ERROR,
                        &format!("rbus list failed: {err}"),
                    ));
                }
            };
            let mut descs = Vec::with_capacity(services.len());
            for svc in services {
                match rbus.describe(&svc) {
                    Ok(desc) => descs.push(desc),
                    Err(err) => {
                        return Some(encode_jsonrpc_error(
                            &id,
                            JSONRPC_INTERNAL_ERROR,
                            &format!("rbus describe '{svc}' failed: {err}"),
                        ));
                    }
                }
            }
            Some(encode_tools_list_result(&id, &descs))
        }
        McpRequest::ToolsCall {
            id,
            name,
            arguments,
        } => {
            let call_req = match mcp_tool_call_to_rbus(&name, &arguments) {
                Ok(req) => req,
                Err(err) => {
                    return Some(encode_jsonrpc_error(
                        &id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid tool call '{name}': {err}"),
                    ));
                }
            };
            match rbus.call(&call_req) {
                Ok(resp) => Some(encode_tool_call_result(&id, &resp)),
                Err(err) => Some(encode_jsonrpc_error(
                    &id,
                    JSONRPC_INTERNAL_ERROR,
                    &format!("rbus call failed: {err}"),
                )),
            }
        }
        McpRequest::ResourcesList { id } => {
            let envelope = JsonValue::Object(vec![
                (String::from("jsonrpc"), JsonValue::Str(String::from("2.0"))),
                (String::from("id"), id.to_json()),
                (
                    String::from("result"),
                    JsonValue::Object(vec![(
                        String::from("resources"),
                        JsonValue::Array(Vec::new()),
                    )]),
                ),
            ]);
            Some(serialize_json(&envelope))
        }
        McpRequest::ResourcesRead { id, uri } => {
            let path = uri
                .strip_prefix("rustic://")
                .or_else(|| uri.strip_prefix("file://"))
                .unwrap_or(uri.as_str());
            if !path.starts_with('/') {
                return Some(encode_jsonrpc_error(
                    &id,
                    JSONRPC_INVALID_PARAMS,
                    "resources/read uri must resolve to an absolute path",
                ));
            }
            let call_req = CallRequest {
                service: String::from("vfs"),
                action: String::from("read"),
                resource: String::from(path),
                args: vec![(String::from("path"), Value::Str(String::from(path)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            match rbus.call(&call_req) {
                Ok(resp) => Some(encode_tool_call_result(&id, &resp)),
                Err(err) => Some(encode_jsonrpc_error(
                    &id,
                    JSONRPC_INTERNAL_ERROR,
                    &format!("rbus call failed: {err}"),
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_rbus::{
        ActionDesc, ActionMask, JSONRPC_METHOD_NOT_FOUND, MCP_PROTOCOL_VERSION, ParamDesc,
        ParamType, parse_json,
    };

    struct MockRBus {
        services: Vec<ServiceDesc>,
        last_call: Option<CallRequest>,
        next_response: Result<CallResponse, RBusError>,
    }

    impl MockRBus {
        fn new() -> Self {
            let vfs = ServiceDesc {
                name: String::from("vfs"),
                version: String::from("1.0"),
                description: String::from("Virtual filesystem service"),
                actions: vec![
                    ActionDesc {
                        name: String::from("read"),
                        description: String::from("Read file contents"),
                        required_action: ActionMask::READ,
                        params: vec![ParamDesc {
                            name: String::from("path"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("Absolute file path"),
                        }],
                    },
                    ActionDesc {
                        name: String::from("write"),
                        description: String::from("Write file contents"),
                        required_action: ActionMask::WRITE,
                        params: vec![
                            ParamDesc {
                                name: String::from("path"),
                                kind: ParamType::Str,
                                required: true,
                                description: String::from("Absolute file path"),
                            },
                            ParamDesc {
                                name: String::from("content"),
                                kind: ParamType::Str,
                                required: true,
                                description: String::from("UTF-8 file content"),
                            },
                        ],
                    },
                ],
            };
            Self {
                services: vec![vfs],
                last_call: None,
                next_response: Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![
                        (String::from("content"), Value::Str(String::from("hello\n"))),
                        (String::from("version"), Value::U64(1)),
                    ]),
                    audit_seq: 7,
                }),
            }
        }
    }

    impl RBusBridge for MockRBus {
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(self.services.iter().map(|s| s.name.clone()).collect())
        }

        fn describe(&mut self, service: &str) -> Result<ServiceDesc, RBusError> {
            self.services
                .iter()
                .find(|s| s.name == service)
                .cloned()
                .ok_or(RBusError::NotFound)
        }

        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.last_call = Some(req.clone());
            self.next_response.clone()
        }
    }

    #[test]
    fn handles_initialize_notification_ping_and_tools_list() {
        let mut rbus = MockRBus::new();

        let init = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"test"}}}"#,
            &mut rbus,
        )
        .unwrap();
        let parsed = parse_json(&init).unwrap();
        assert_eq!(parsed.get("id").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            parsed
                .get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(JsonValue::as_str),
            Some(MCP_PROTOCOL_VERSION)
        );
        assert_eq!(
            parsed
                .get("result")
                .and_then(|r| r.get("serverInfo"))
                .and_then(|s| s.get("name"))
                .and_then(JsonValue::as_str),
            Some(SERVER_NAME)
        );

        assert_eq!(
            handle_mcp_line(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                &mut rbus
            ),
            None
        );
        assert_eq!(handle_mcp_line("   \r\n", &mut rbus), None);

        let ping =
            handle_mcp_line(r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#, &mut rbus).unwrap();
        let ping_json = parse_json(&ping).unwrap();
        assert_eq!(ping_json.get("id").and_then(JsonValue::as_str), Some("p1"));
        assert!(ping_json.get("result").is_some());

        let tools = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &mut rbus,
        )
        .unwrap();
        let tools_json = parse_json(&tools).unwrap();
        let arr = tools_json
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(
            arr[0].get("name").and_then(JsonValue::as_str),
            Some("vfs.read")
        );
        assert_eq!(
            arr[1].get("name").and_then(JsonValue::as_str),
            Some("vfs.write")
        );
    }

    #[test]
    fn bridges_tools_call_success_denial_conflict_and_jsonrpc_errors() {
        let mut rbus = MockRBus::new();

        // Successful tool call preserves expected_version and idempotency_key.
        let reply = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vfs.write","arguments":{"path":"/work/alpha/doc.txt","content":"agent edit\n","expected_version":1,"idempotency_key":42}}}"#,
            &mut rbus,
        )
        .unwrap();
        let last = rbus.last_call.as_ref().unwrap();
        assert_eq!(last.service, "vfs");
        assert_eq!(last.action, "write");
        assert_eq!(last.resource, "/work/alpha/doc.txt");
        assert_eq!(last.expected_version, Some(1));
        assert_eq!(last.idempotency_key, Some(42));

        let parsed = parse_json(&reply).unwrap();
        assert_eq!(
            parsed
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonValue::as_bool),
            Some(false)
        );

        // Denied RBus CallResponse becomes MCP isError=true with "denied".
        rbus.next_response = Ok(CallResponse {
            status: Err(RBusError::Denied),
            new_version: None,
            payload: Value::Null,
            audit_seq: 8,
        });
        let denied = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vfs.read","arguments":{"path":"/work/beta/secret.txt"}}}"#,
            &mut rbus,
        )
        .unwrap();
        let denied_json = parse_json(&denied).unwrap();
        assert_eq!(
            denied_json
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        let inner_text = denied_json
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .get("text")
            .and_then(JsonValue::as_str)
            .unwrap();
        let inner = parse_json(inner_text).unwrap();
        assert_eq!(
            inner.get("error").and_then(JsonValue::as_str),
            Some("denied")
        );

        // Invalid JSON and unknown method produce standard JSON-RPC errors.
        let bad_json = handle_mcp_line("{broken", &mut rbus).unwrap();
        let bad_parsed = parse_json(&bad_json).unwrap();
        assert_eq!(
            bad_parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(JSONRPC_PARSE_ERROR)
        );

        let unknown =
            handle_mcp_line(r#"{"jsonrpc":"2.0","id":5,"method":"no/such"}"#, &mut rbus).unwrap();
        let unknown_parsed = parse_json(&unknown).unwrap();
        assert_eq!(
            unknown_parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(JSONRPC_METHOD_NOT_FOUND)
        );

        // Malformed tool name (missing dot) returns JSONRPC_INVALID_PARAMS.
        let bad_tool = handle_mcp_line(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nodot","arguments":{}}}"#,
            &mut rbus,
        )
        .unwrap();
        let bad_tool_parsed = parse_json(&bad_tool).unwrap();
        assert_eq!(
            bad_tool_parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(JSONRPC_INVALID_PARAMS)
        );
    }

    #[test]
    fn line_framer_handles_chunks_crlf_invalid_utf8_and_overflow_recovery() {
        let mut framer = LineFramer::with_limit(16);

        assert!(framer.feed(b"{\"id\":1").is_empty());
        let batch = framer.feed(b"}\r\n{\"id\":2}\n");
        assert_eq!(
            batch,
            vec![
                Ok(String::from("{\"id\":1}")),
                Ok(String::from("{\"id\":2}")),
            ]
        );

        let bad_utf8 = framer.feed(&[0xff, 0xfe, b'\n']);
        assert_eq!(bad_utf8, vec![Err(LineFrameError::InvalidUtf8)]);

        let over = framer.feed(b"0123456789abcdefXoverflow\nok\n");
        assert_eq!(
            over,
            vec![Err(LineFrameError::LineTooLong), Ok(String::from("ok"))]
        );
    }
}
