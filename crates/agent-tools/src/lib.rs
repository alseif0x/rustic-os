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
pub mod rai_catalog;
pub mod rai_discovery;
pub mod rai_schema;
pub mod rai_session;
pub mod rai_verify;
pub mod schema;

#[cfg(test)]
mod rai_tests;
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
pub use rai_discovery::{
    ActionAvailability, DEFAULT_DISCOVER_LIMIT, DiscoverError, DiscoverQuery, DiscoverResponse,
    DiscoveredActionItem, EffectClass, ExecutionDomain, ExpandedActionSchema, MAX_DISCOVER_LIMIT,
    MAX_DISCOVER_QUERY_BYTES, MAX_SCHEMA_EXPAND_IDS, RAI_ACTION_CATALOG, RaiActionDescriptor,
    SchemaExpandRequest, SchemaExpandResponse, SchemaExpandStatus, action_discover_tool_spec,
    action_schema_tool_spec, descriptor_revision, discover_actions,
    encode_progressive_mcp_tools_list, expand_action_schemas, find_action_descriptor,
    find_descriptor_in_catalog,
};
pub use rai_session::{
    MAX_RAI_SESSION_SUMMARY_BYTES, RAI_PROTOCOL_VERSION, RaiActionFamilySummary,
    RaiActiveMissionSummary, RaiClientState, RaiLimits, RaiSessionContext, RaiSessionSummary,
    RaiWorkspaceSummary, build_rai_session_summary, tool_confirmation_required,
};
pub use rai_verify::{
    CallerIdentity, DryRunPostgresFixture, ObservedStatus, ParityWorkspace, PgRuntimeOutcome,
    PgSetupRequest, PreflightCheck, PreflightResult, PreviewResult, ProjectTestFixture, TestOracle,
    TestRunRequest, VerificationReceipt, VerifyError, VerifyResult, WaitOutcome,
    canonical_input_digest, execute_reviewed,
};
