// SPDX-License-Identifier: Apache-2.0
//! Canonical 20-tool RusticOS agent catalog, grant-based capability filtering,
//! MCP/OpenAI/Anthropic schema exporters, and deterministic `RBus` translation layer.
//!
//! Shared identically by the external MCP edge adapter (`apps/mcp-adapter`) and the
//! internal assistant (`apps/assistant`) so external and internal agents operate over
//! the exact same bounded tool surface without ever exposing raw internal broker services.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod catalog;
pub mod executor;
pub mod export;
pub mod schema;

#[cfg(test)]
mod tests;

pub use catalog::{
    CANONICAL_TOOL_COUNT, CANONICAL_TOOLS, CapabilityClause, MAX_WAIT_SECONDS, ToolGroup,
    ToolRequirement, ToolSpec, filter_tools_for_grants, find_tool, is_grant_live,
    is_tool_permitted, is_wait_tool,
};
pub use executor::{
    DEFAULT_SEARCH_MAX_RESULTS, MAX_SEARCH_DEPTH, MAX_SEARCH_FILES, MAX_SEARCH_RESULTS_CAP,
    MAX_SEARCH_TOTAL_BYTES, SelfGrantsSnapshot, ToolExecError, ToolExecutor,
    decode_self_grants_payload, execute_tool, is_wait_resolved, query_self_grants,
    recommended_wait_poll_ms, requested_wait_seconds,
};
pub use export::{
    encode_mcp_tools_list, tool_to_anthropic_json, tool_to_gemini_json, tool_to_mcp_json,
    tool_to_openai_json, tools_to_anthropic_json, tools_to_gemini_json, tools_to_mcp_json,
    tools_to_openai_json,
};
