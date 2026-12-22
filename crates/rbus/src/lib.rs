// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` unified typed capability/action/state/audit bus (`RBus`),
//! `ADR-0002` authority engine, and edge MCP JSON-RPC 2.0 translator for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod codec;

pub mod audit;
pub mod authority;
pub mod error;
pub mod json;
pub mod mcp;
pub mod schema;
pub mod wire;

pub use audit::{
    AuditEntry, AuditLog, AuditOutcome, DEFAULT_AUDIT_CAPACITY, decode_entries, encode_entries,
    format_entries_jsonl,
};
pub use authority::{
    ActionMask, AuthorityTable, AutonomyMode, ConfirmationPolicy, GrantId, GrantRecord,
    ResourceScope, SubjectId, is_valid_service_name, normalize_workspace_path,
};
pub use error::RBusError;
pub use json::{
    JsonValue, MAX_JSON_DEPTH, MAX_JSON_ITEMS, MAX_JSON_STRING_BYTES, parse_json, serialize_json,
    write_json_str,
};
pub use mcp::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, MCP_PROTOCOL_VERSION, McpId, McpParseError,
    McpRequest, encode_initialize_result, encode_jsonrpc_error, encode_ping_result,
    encode_tool_call_result, encode_tools_list_result, json_to_value, mcp_tool_call_to_rbus,
    parse_mcp_line, value_to_json,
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
