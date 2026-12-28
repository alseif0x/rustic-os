// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` unified typed capability/action/state/audit bus (`RBus`),
//! `ADR-0002` authority engine, and edge MCP JSON-RPC 2.0 translator for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod codec;

pub mod audit;
pub mod authority;
pub mod dynamic;
pub mod error;
pub mod json;
pub mod mcp;
pub mod schema;
pub mod wire;

pub use audit::{
    AUDIT_WIRE_VERSION, AUDIT_WIRE_VERSION_V1, AuditEntry, AuditLog, AuditMeta, AuditOutcome,
    DEFAULT_AUDIT_CAPACITY, decode_entries, encode_entries, encode_entries_v1,
    format_entries_jsonl,
};
pub use authority::{
    ActionMask, AuthorityTable, AutonomyMode, ConfirmationPolicy, GrantId, GrantRecord,
    ResourceScope, SubjectId, is_valid_service_name, normalize_workspace_path,
};
pub use dynamic::{FORWARDED_CALL_WIRE_VERSION, ForwardedCall};
pub use error::RBusError;
pub use json::{
    JsonValue, MAX_JSON_DEPTH, MAX_JSON_ITEMS, MAX_JSON_STRING_BYTES, parse_json, serialize_json,
    write_json_str,
};
pub use mcp::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, MCP_DEFAULT_DISCOVER_CACHE_SCOPE,
    MCP_DEFAULT_DISCOVER_TTL_MS, MCP_DEFAULT_INSTRUCTIONS, MCP_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_2024_11_05, MCP_PROTOCOL_VERSION_2025_11_25,
    MCP_PROTOCOL_VERSION_2026_07_28, MCP_SUPPORTED_VERSIONS, McpId, McpParseError, McpRequest,
    encode_discover_result, encode_discover_result_with_rai, encode_initialize_result,
    encode_initialize_result_for_version, encode_initialize_result_with_rai, encode_jsonrpc_error,
    encode_jsonrpc_result, encode_ping_result, encode_tool_call_cancelled_result,
    encode_tool_call_result, encode_tools_list_result, json_to_value, mcp_tool_call_to_rbus,
    negotiate_initialize_version, parse_mcp_line, value_to_json,
};
pub use schema::{
    ActionDesc, ParamDesc, ParamType, SchemaRegistry, ServiceDesc, decode_service_list,
    encode_service_list,
};
pub use wire::{
    CallRequest, CallResponse, GrantIssuePayload, GrantSummary, RBUS_FRAME_BYTES,
    RBUS_WIRE_VERSION, RBusOp, RBusReply, RBusRequest, RBusRequestPayload, Value,
    WIRE_MAX_BYTES_LEN, WIRE_MAX_COLLECTION_ITEMS, WIRE_MAX_PAYLOAD_BYTES, WIRE_MAX_STRING_BYTES,
    WIRE_MAX_VALUE_DEPTH, decode_grant_records, decode_grant_summaries, encode_grant_records,
    encode_grant_summaries,
};
