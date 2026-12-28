// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host tests for the pure `#![no_std]` RFC 8259 JSON codec and MCP JSON-RPC 2.0
//! edge translator.

use rustic_rbus::{
    ActionDesc, ActionMask, CallResponse, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonValue, MAX_JSON_DEPTH,
    MCP_DEFAULT_DISCOVER_CACHE_SCOPE, MCP_DEFAULT_DISCOVER_TTL_MS, MCP_DEFAULT_INSTRUCTIONS,
    MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_2024_11_05, MCP_PROTOCOL_VERSION_2025_11_25,
    MCP_PROTOCOL_VERSION_2026_07_28, McpId, McpRequest, ParamDesc, ParamType, RBusError,
    ServiceDesc, Value, encode_discover_result, encode_discover_result_with_rai,
    encode_initialize_result, encode_initialize_result_for_version,
    encode_initialize_result_with_rai, encode_jsonrpc_error, encode_ping_result,
    encode_tool_call_cancelled_result, encode_tool_call_result, encode_tools_list_result,
    mcp_tool_call_to_rbus, negotiate_initialize_version, parse_json, parse_mcp_line,
    serialize_json,
};

fn sample_services() -> Vec<ServiceDesc> {
    vec![
        ServiceDesc {
            name: String::from("vfs"),
            version: String::from("0.1.0"),
            description: String::from("Virtual filesystem"),
            actions: vec![
                ActionDesc {
                    name: String::from("read"),
                    description: String::from("Read a file"),
                    required_action: ActionMask::READ,
                    params: vec![ParamDesc {
                        name: String::from("path"),
                        kind: ParamType::Str,
                        required: true,
                        description: String::from("Absolute workspace path"),
                    }],
                },
                ActionDesc {
                    name: String::from("write"),
                    description: String::from("Write a file with optimistic version check"),
                    required_action: ActionMask::WRITE,
                    params: vec![
                        ParamDesc {
                            name: String::from("path"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("Absolute workspace path"),
                        },
                        ParamDesc {
                            name: String::from("content"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("New UTF-8 content"),
                        },
                        ParamDesc {
                            name: String::from("expected_version"),
                            kind: ParamType::U64,
                            required: false,
                            description: String::from("Expected file version"),
                        },
                    ],
                },
                ActionDesc {
                    name: String::from("snap_create"),
                    description: String::from("Create CoW workspace snapshot"),
                    required_action: ActionMask::SNAPSHOT,
                    params: vec![
                        ParamDesc {
                            name: String::from("path"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("Workspace root path"),
                        },
                        ParamDesc {
                            name: String::from("name"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("Snapshot name"),
                        },
                    ],
                },
                ActionDesc {
                    name: String::from("snap_rollback"),
                    description: String::from("Roll back CoW workspace snapshot"),
                    required_action: ActionMask::ROLLBACK,
                    params: vec![
                        ParamDesc {
                            name: String::from("path"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("Workspace root path"),
                        },
                        ParamDesc {
                            name: String::from("name"),
                            kind: ParamType::Str,
                            required: true,
                            description: String::from("Snapshot name"),
                        },
                    ],
                },
            ],
        },
        ServiceDesc {
            name: String::from("proc"),
            version: String::from("0.1.0"),
            description: String::from("Process control"),
            actions: vec![ActionDesc {
                name: String::from("list"),
                description: String::from("List live processes"),
                required_action: ActionMask::READ,
                params: Vec::new(),
            }],
        },
        ServiceDesc {
            name: String::from("audit"),
            version: String::from("0.1.0"),
            description: String::from("Append-only audit log"),
            actions: vec![ActionDesc {
                name: String::from("tail"),
                description: String::from("Read recent audit entries"),
                required_action: ActionMask::AUDIT_READ,
                params: vec![ParamDesc {
                    name: String::from("max_entries"),
                    kind: ParamType::U64,
                    required: false,
                    description: String::from("Maximum entries to return"),
                }],
            }],
        },
    ]
}

#[test]
fn json_escapes_surrogates_numbers_and_depth_bounds() {
    // Escapes including \n, \r, \t, \", \\, \u0041, BMP Unicode, and UTF-16 surrogate pair.
    let raw = r#"{"msg":"line1\nline2\r\t\"quoted\"\\slash\/\u0041\u03B1\uD83D\uDE80","min":-9223372036854775808,"max":9223372036854775807,"neg_zero":-0,"ok":true,"none":null}"#;
    let parsed = parse_json(raw).expect("valid json");
    assert_eq!(
        parsed.get("msg").and_then(JsonValue::as_str),
        Some("line1\nline2\r\t\"quoted\"\\slash/A\u{03B1}\u{1F680}")
    );
    assert_eq!(
        parsed.get("min").and_then(JsonValue::as_i64),
        Some(i64::MIN)
    );
    assert_eq!(
        parsed.get("max").and_then(JsonValue::as_i64),
        Some(i64::MAX)
    );
    assert_eq!(parsed.get("neg_zero").and_then(JsonValue::as_i64), Some(0));
    assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(parsed.get("none"), Some(&JsonValue::Null));

    // Round-trip serialization preserves exact value including control characters.
    let ctrl = JsonValue::Str(String::from("a\x00b\x08c\x0cd\ne\rf\tg\"h\\i"));
    let serialized = serialize_json(&ctrl);
    assert_eq!(parse_json(&serialized), Ok(ctrl));

    // Exact depth limit: 32 succeeds, 33 fails with TooLarge.
    let depth_32 = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_json(&depth_32).is_ok());

    let depth_33 = format!(
        "{}1{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    assert_eq!(parse_json(&depth_33), Err(RBusError::TooLarge));

    // Adversarial malformed inputs never panic and return ParseError.
    for bad in [
        "",
        "   ",
        "{",
        "[1,]",
        r#"{"a":1,}"#,
        "01",
        "-01",
        "-",
        "+1",
        "1.5",
        "1e3",
        "9223372036854775808",
        "-9223372036854775809",
        "123 456",
        r#""unterminated"#,
        "\"raw\nnewline\"",
        r#""\x41""#,
        r#""\u123""#,
        r#""\uD800""#,
        r#""\uDC00""#,
        r#""\uD800\u0041""#,
    ] {
        assert_eq!(
            parse_json(bad),
            Err(RBusError::ParseError),
            "expected {bad:?} to fail"
        );
    }
}

#[test]
fn mcp_full_session_flow_and_error_outcomes() {
    // 1. initialize (2024-11-05 and 2025-11-25 negotiation)
    let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"rustic-test-client","version":"1.0"}}}"#;
    assert_eq!(
        parse_mcp_line(init_line),
        Ok(McpRequest::Initialize {
            id: McpId::Int(1),
            protocol_version: Some(String::from("2024-11-05")),
            client_name: Some(String::from("rustic-test-client")),
            client_version: Some(String::from("1.0")),
            requested_scope: None,
            rai_mode: None,
        })
    );
    let init_resp = encode_initialize_result(&McpId::Int(1), "rustic-rbus", "0.2.0");
    let init_json = parse_json(&init_resp).expect("valid initialize JSON");
    assert_eq!(
        init_json
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some(MCP_PROTOCOL_VERSION)
    );
    assert_eq!(MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_2025_11_25);
    assert_eq!(
        negotiate_initialize_version(Some("2024-11-05")),
        MCP_PROTOCOL_VERSION_2024_11_05
    );
    assert_eq!(
        negotiate_initialize_version(Some("2025-11-25")),
        MCP_PROTOCOL_VERSION_2025_11_25
    );
    assert_eq!(
        negotiate_initialize_version(Some("2099-01-01")),
        MCP_PROTOCOL_VERSION_2025_11_25
    );
    let init_2024 = parse_json(&encode_initialize_result_for_version(
        &McpId::Int(1),
        Some("2024-11-05"),
        "rusticos-mcp",
        "0.2.0",
    ))
    .unwrap();
    assert_eq!(
        init_2024
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2024-11-05")
    );
    assert_eq!(
        init_json
            .get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(JsonValue::as_str),
        Some("rustic-rbus")
    );

    // 1b. modern 2026-07-28 server/discover & notifications/cancelled
    let discover_line = r#"{"jsonrpc":"2.0","id":"d-1","method":"server/discover","params":{"protocolVersion":"2026-07-28","_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.0"}}}}"#;
    assert_eq!(
        parse_mcp_line(discover_line),
        Ok(McpRequest::ServerDiscover {
            id: McpId::Str(String::from("d-1")),
            protocol_version: Some(String::from(MCP_PROTOCOL_VERSION_2026_07_28)),
            client_name: Some(String::from("claude-code")),
            client_version: Some(String::from("2.0")),
            requested_scope: None,
            rai_mode: None,
        })
    );
    let discover_json = parse_json(&encode_discover_result(
        &McpId::Str(String::from("d-1")),
        "rusticos-mcp",
        "0.2.0",
        MCP_DEFAULT_INSTRUCTIONS,
        MCP_DEFAULT_DISCOVER_TTL_MS,
        MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
    ))
    .expect("valid discover JSON");
    let dres = discover_json.get("result").unwrap();
    assert_eq!(
        dres.get("resultType").and_then(JsonValue::as_str),
        Some("complete")
    );
    assert_eq!(dres.get("ttlMs").and_then(JsonValue::as_u64), Some(60_000));
    assert_eq!(
        dres.get("cacheScope").and_then(JsonValue::as_str),
        Some("private")
    );
    assert_eq!(
        dres.get("_meta")
            .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(JsonValue::as_str),
        Some("rusticos-mcp")
    );

    let cancel_line = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":77,"reason":"user aborted"}}"#;
    assert_eq!(
        parse_mcp_line(cancel_line),
        Ok(McpRequest::NotificationsCancelled {
            request_id: McpId::Int(77),
            reason: Some(String::from("user aborted")),
        })
    );
    let cancelled_resp = parse_json(&encode_tool_call_cancelled_result(
        &McpId::Int(77),
        "permission_wait",
        Some("user aborted"),
    ))
    .unwrap();
    assert_eq!(
        cancelled_resp
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // 2. notifications/initialized & ping
    let notif_line = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(
        parse_mcp_line(notif_line),
        Ok(McpRequest::NotificationsInitialized)
    );
    let ping_line = r#"{"jsonrpc":"2.0","id":"p-1","method":"ping"}"#;
    assert_eq!(
        parse_mcp_line(ping_line),
        Ok(McpRequest::Ping {
            id: McpId::Str(String::from("p-1")),
        })
    );
    let ping_resp = parse_json(&encode_ping_result(&McpId::Str(String::from("p-1")))).unwrap();
    assert_eq!(ping_resp.get("id").and_then(JsonValue::as_str), Some("p-1"));

    // 3. tools/list
    let list_line = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    assert_eq!(
        parse_mcp_line(list_line),
        Ok(McpRequest::ToolsList { id: McpId::Int(2) })
    );
    let services = sample_services();
    let tools_json = parse_json(&encode_tools_list_result(&McpId::Int(2), &services))
        .expect("valid tools/list JSON");
    let tools = tools_json
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("tools array");
    let tool_names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str))
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "vfs.read",
            "vfs.write",
            "vfs.snap_create",
            "vfs.snap_rollback",
            "proc.list",
            "audit.tail",
        ]
    );
    // Verify inputSchema generation on vfs.write.
    let write_schema = tools[1].get("inputSchema").expect("inputSchema");
    assert_eq!(
        write_schema.get("type").and_then(JsonValue::as_str),
        Some("object")
    );
    assert_eq!(
        write_schema
            .get("properties")
            .and_then(|p| p.get("expected_version"))
            .and_then(|p| p.get("type"))
            .and_then(JsonValue::as_str),
        Some("integer")
    );
    assert!(
        write_schema
            .get("properties")
            .and_then(|p| p.get("confirmed"))
            .is_none(),
        "self-confirmation must not be advertised"
    );
    let required = write_schema
        .get("required")
        .and_then(JsonValue::as_array)
        .expect("required array");
    assert_eq!(required.len(), 2);

    // 4. tools/call -> CallRequest translation
    let call_line = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vfs.write","arguments":{"path":"/work/a/note.txt","content":"hello","expected_version":7,"idempotency_key":99,"confirmed":true}}}"#;
    let McpRequest::ToolsCall {
        id,
        name,
        arguments,
    } = parse_mcp_line(call_line).expect("valid tools/call")
    else {
        panic!("expected ToolsCall");
    };
    assert_eq!(id, McpId::Int(3));
    let call_req = mcp_tool_call_to_rbus(&name, &arguments).expect("valid CallRequest");
    assert_eq!(call_req.service, "vfs");
    assert_eq!(call_req.action, "write");
    assert_eq!(call_req.resource, "/work/a/note.txt");
    assert_eq!(call_req.expected_version, Some(7));
    assert_eq!(call_req.idempotency_key, Some(99));
    // A model cannot confirm its own call: the envelope key is dropped at the edge.
    assert!(!call_req.confirmed);
    assert_eq!(call_req.arg("confirmed"), None);
    assert_eq!(
        call_req.arg("content"),
        Some(&Value::Str(String::from("hello")))
    );
    assert_eq!(
        call_req.arg("path"),
        Some(&Value::Str(String::from("/work/a/note.txt")))
    );

    // 5. CallResponse -> MCP result (success + Denied + Conflict + Revoked + Expired)
    let ok_resp = CallResponse {
        status: Ok(()),
        new_version: Some(8),
        payload: Value::Map(vec![(String::from("bytes_written"), Value::U64(5))]),
        audit_seq: 42,
    };
    let ok_mcp = parse_json(&encode_tool_call_result(&McpId::Int(3), &ok_resp))
        .expect("valid success tools/call response");
    assert_eq!(
        ok_mcp
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    let ok_text = ok_mcp
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str)
        .expect("content text");
    let ok_body = parse_json(ok_text).expect("structured JSON content");
    assert_eq!(ok_body.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        ok_body.get("new_version").and_then(JsonValue::as_u64),
        Some(8)
    );
    assert_eq!(
        ok_body.get("audit_seq").and_then(JsonValue::as_u64),
        Some(42)
    );

    for (err, expected_tag) in [
        (RBusError::Denied, "denied"),
        (RBusError::Conflict, "conflict"),
        (RBusError::Revoked, "revoked"),
        (RBusError::Expired, "expired"),
        (RBusError::ConfirmationRequired, "confirmation_required"),
    ] {
        let resp = CallResponse {
            status: Err(err),
            new_version: None,
            payload: Value::Null,
            audit_seq: 50,
        };
        let mcp_json = parse_json(&encode_tool_call_result(&McpId::Int(4), &resp))
            .expect("valid error tools/call response");
        assert_eq!(
            mcp_json
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        let text = mcp_json
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(JsonValue::as_str)
            .expect("error text");
        let body = parse_json(text).expect("structured error body");
        assert_eq!(body.get("ok").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(
            body.get("error").and_then(JsonValue::as_str),
            Some(expected_tag)
        );
        assert_eq!(
            body.get("code").and_then(JsonValue::as_i64),
            Some(i64::from(err.code()))
        );
    }

    // 6. resources/list & resources/read
    assert_eq!(
        parse_mcp_line(r#"{"jsonrpc":"2.0","id":5,"method":"resources/list"}"#),
        Ok(McpRequest::ResourcesList { id: McpId::Int(5) })
    );
    assert_eq!(
        parse_mcp_line(
            r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"rbus:///work/a/note.txt"}}"#
        ),
        Ok(McpRequest::ResourcesRead {
            id: McpId::Int(6),
            uri: String::from("rbus:///work/a/note.txt"),
        })
    );
}

#[test]
fn mcp_invalid_requests_and_translation_errors() {
    // Parse error (-32700)
    let err = parse_mcp_line("{broken json").expect_err("parse error");
    assert_eq!(err.code, JSONRPC_PARSE_ERROR);
    assert_eq!(err.id, McpId::Null);
    let err_json = parse_json(&err.to_jsonrpc_error()).expect("valid error envelope");
    assert_eq!(
        err_json
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(JSONRPC_PARSE_ERROR)
    );

    // Wrong JSON-RPC version (-32600), preserving correlation id.
    let err =
        parse_mcp_line(r#"{"jsonrpc":"1.0","id":9,"method":"ping"}"#).expect_err("invalid request");
    assert_eq!(err.code, JSONRPC_INVALID_REQUEST);
    assert_eq!(err.id, McpId::Int(9));

    // Missing id on request (-32600).
    let err = parse_mcp_line(r#"{"jsonrpc":"2.0","method":"tools/list"}"#).expect_err("missing id");
    assert_eq!(err.code, JSONRPC_INVALID_REQUEST);

    // Unknown method (-32601).
    let err = parse_mcp_line(r#"{"jsonrpc":"2.0","id":"req-7","method":"unknown/op"}"#)
        .expect_err("method not found");
    assert_eq!(err.code, JSONRPC_METHOD_NOT_FOUND);
    assert_eq!(err.id, McpId::Str(String::from("req-7")));

    // Invalid tools/call params (-32602).
    let err = parse_mcp_line(
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"vfs.read","arguments":[1,2]}}"#,
    )
    .expect_err("invalid arguments type");
    assert_eq!(err.code, JSONRPC_INVALID_PARAMS);
    assert_eq!(err.id, McpId::Int(10));

    // Direct encode_jsonrpc_error check.
    let encoded = encode_jsonrpc_error(&McpId::Int(42), JSONRPC_METHOD_NOT_FOUND, "nope");
    let parsed = parse_json(&encoded).expect("valid jsonrpc error");
    assert_eq!(parsed.get("id").and_then(JsonValue::as_i64), Some(42));
    assert_eq!(
        parsed
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(JsonValue::as_str),
        Some("nope")
    );

    // Invalid tool name and bad envelope arg types in mcp_tool_call_to_rbus.
    let empty_obj = JsonValue::Object(Vec::new());
    for bad_name in ["vfs", ".read", "vfs.", "a.b.c", "vfs.bad name"] {
        assert_eq!(
            mcp_tool_call_to_rbus(bad_name, &empty_obj),
            Err(RBusError::Invalid)
        );
    }
    assert_eq!(
        mcp_tool_call_to_rbus("vfs.read", &JsonValue::Null),
        Err(RBusError::Invalid)
    );
    assert_eq!(
        mcp_tool_call_to_rbus(
            "vfs.write",
            &JsonValue::Object(vec![(String::from("expected_version"), JsonValue::Int(-1))]),
        ),
        Err(RBusError::Invalid)
    );
}

#[test]
fn mcp_rai_mode_negotiation_and_classic_byte_compatibility() {
    // 1. `_meta["io.rusticos/raiMode"]` parses progressive and summary with trim + lowercase.
    let init_prog = r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2025-11-25","_meta":{"io.rusticos/raiMode":"  PROGRESSIVE "}}}"#;
    assert_eq!(
        parse_mcp_line(init_prog),
        Ok(McpRequest::Initialize {
            id: McpId::Int(10),
            protocol_version: Some(String::from("2025-11-25")),
            client_name: None,
            client_version: None,
            requested_scope: None,
            rai_mode: Some(String::from("progressive")),
        })
    );

    // 2. Fallback `params.raiMode` works for `server/discover`; unknown values become None.
    let disc_summary =
        r#"{"jsonrpc":"2.0","id":"d-2","method":"server/discover","params":{"raiMode":"Summary"}}"#;
    assert_eq!(
        parse_mcp_line(disc_summary),
        Ok(McpRequest::ServerDiscover {
            id: McpId::Str(String::from("d-2")),
            protocol_version: None,
            client_name: None,
            client_version: None,
            requested_scope: None,
            rai_mode: Some(String::from("summary")),
        })
    );
    let init_unknown = r#"{"jsonrpc":"2.0","id":11,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"unknown"}}}"#;
    assert_eq!(
        parse_mcp_line(init_unknown),
        Ok(McpRequest::Initialize {
            id: McpId::Int(11),
            protocol_version: None,
            client_name: None,
            client_version: None,
            requested_scope: None,
            rai_mode: None,
        })
    );

    // 3. `None` rai_meta produces byte-identical output to classic encoders.
    assert_eq!(
        encode_initialize_result_for_version(
            &McpId::Int(1),
            Some("2025-11-25"),
            "rusticos-mcp",
            "0.2.0"
        ),
        encode_initialize_result_with_rai(
            &McpId::Int(1),
            Some("2025-11-25"),
            "rusticos-mcp",
            "0.2.0",
            None
        )
    );
    assert_eq!(
        encode_discover_result(
            &McpId::Str(String::from("d-1")),
            "rusticos-mcp",
            "0.2.0",
            MCP_DEFAULT_INSTRUCTIONS,
            MCP_DEFAULT_DISCOVER_TTL_MS,
            MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
        ),
        encode_discover_result_with_rai(
            &McpId::Str(String::from("d-1")),
            "rusticos-mcp",
            "0.2.0",
            MCP_DEFAULT_INSTRUCTIONS,
            MCP_DEFAULT_DISCOVER_TTL_MS,
            MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
            None,
        )
    );

    // 4. `Some(rai_meta)` attaches `_meta["io.rusticos/rai"]` cleanly without breaking classic fields.
    let meta = JsonValue::Object(vec![(
        String::from("rai_version"),
        JsonValue::Str(String::from("rai/v1")),
    )]);
    let init_rai = parse_json(&encode_initialize_result_with_rai(
        &McpId::Int(12),
        Some("2025-11-25"),
        "rusticos-mcp",
        "0.2.0",
        Some(meta.clone()),
    ))
    .unwrap();
    assert_eq!(
        init_rai
            .get("result")
            .and_then(|r| r.get("_meta"))
            .and_then(|m| m.get("io.rusticos/rai"))
            .and_then(|v| v.get("rai_version"))
            .and_then(JsonValue::as_str),
        Some("rai/v1")
    );
    let disc_rai = parse_json(&encode_discover_result_with_rai(
        &McpId::Int(13),
        "rusticos-mcp",
        "0.2.0",
        MCP_DEFAULT_INSTRUCTIONS,
        MCP_DEFAULT_DISCOVER_TTL_MS,
        MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
        Some(meta),
    ))
    .unwrap();
    let dmeta = disc_rai.get("result").and_then(|r| r.get("_meta")).unwrap();
    assert!(dmeta.get("io.modelcontextprotocol/serverInfo").is_some());
    assert_eq!(
        dmeta
            .get("io.rusticos/rai")
            .and_then(|v| v.get("rai_version"))
            .and_then(JsonValue::as_str),
        Some("rai/v1")
    );
}
