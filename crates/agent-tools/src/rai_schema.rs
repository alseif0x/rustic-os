// SPDX-License-Identifier: Apache-2.0
//! On-demand `rai/v1` schema expansion (`action_schema`) and opt-in progressive MCP
//! `tools/list` bootstrap encoding (`#363`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{GrantRecord, JsonValue, McpId, Value, json_to_value, serialize_json};

use crate::catalog::{find_tool, is_grant_live, is_tool_permitted};
use crate::export::tool_to_mcp_json;
use crate::rai_catalog::{
    ActionAvailability, RAI_ACTION_CATALOG, RaiActionDescriptor, descriptor_revision,
    find_descriptor_in_catalog,
};
use crate::rai_discovery::{DiscoverError, extract_opt_string_list};
use crate::rai_session::tool_confirmation_required;

/// Maximum number of action IDs expanded per `action_schema` call.
pub const MAX_SCHEMA_EXPAND_IDS: usize = 8;

/// Request input for [`expand_action_schemas`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaExpandRequest {
    pub action_ids: Vec<String>,
    pub expected_revisions: BTreeMap<String, String>,
}

impl SchemaExpandRequest {
    /// Parses a JSON arguments object from MCP `action_schema` into a validated request.
    pub fn from_json(arguments: &JsonValue) -> Result<Self, DiscoverError> {
        if arguments.as_object().is_none() {
            return Err(DiscoverError::InvalidQuery(String::from(
                "arguments must be a JSON object",
            )));
        }
        let action_ids = extract_opt_string_list(arguments, "action_ids")?;
        if action_ids.is_empty() {
            return Err(DiscoverError::InvalidQuery(String::from(
                "action_schema requires non-empty string array 'action_ids'",
            )));
        }
        if action_ids.len() > MAX_SCHEMA_EXPAND_IDS {
            return Err(DiscoverError::InvalidQuery(format!(
                "action_schema accepts at most {MAX_SCHEMA_EXPAND_IDS} action_ids per call"
            )));
        }
        let mut expected_revisions = BTreeMap::new();
        if let Some(val) = arguments.get("expected_revisions")
            && !matches!(val, JsonValue::Null)
        {
            let Some(entries) = val.as_object() else {
                return Err(DiscoverError::InvalidQuery(String::from(
                    "expected_revisions must be a JSON object",
                )));
            };
            for (k, v) in entries {
                let Some(rev) = v.as_str() else {
                    return Err(DiscoverError::InvalidQuery(format!(
                        "expected_revisions['{k}'] must be a string"
                    )));
                };
                expected_revisions.insert(k.clone(), String::from(rev.trim()));
            }
        }
        Ok(Self {
            action_ids,
            expected_revisions,
        })
    }
}

/// Resolution status for each requested action in [`SchemaExpandResponse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemaExpandStatus {
    Ok,
    StaleDescriptor,
    HandlerUnavailable,
    Unauthorized,
    Unsupported,
    NotFound,
}

impl SchemaExpandStatus {
    /// Returns the stable wire identifier for this expansion status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::StaleDescriptor => "stale_descriptor",
            Self::HandlerUnavailable => "handler_unavailable",
            Self::Unauthorized => "unauthorized",
            Self::Unsupported => "unsupported",
            Self::NotFound => "not_found",
        }
    }
}

/// One expanded action entry returned by [`expand_action_schemas`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandedActionSchema {
    pub action_id: String,
    pub tool_name: Option<String>,
    pub status: SchemaExpandStatus,
    pub descriptor_revision: Option<String>,
    pub current_revision: Option<String>,
    pub availability: Option<ActionAvailability>,
    pub confirmation_required: Option<bool>,
    pub input_schema: Option<JsonValue>,
    pub recovery_hint: Option<String>,
}

impl ExpandedActionSchema {
    fn rejected(action_id: &str, status: SchemaExpandStatus, hint: &str) -> Self {
        Self {
            action_id: String::from(action_id),
            tool_name: None,
            status,
            descriptor_revision: None,
            current_revision: None,
            availability: None,
            confirmation_required: None,
            input_schema: None,
            recovery_hint: Some(String::from(hint)),
        }
    }

    /// Serializes this expanded entry to compact JSON.
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            jstr("action_id", &self.action_id),
            jstr("status", self.status.as_str()),
        ];
        if let Some(name) = &self.tool_name {
            fields.push(jstr("tool_name", name));
        }
        if let Some(rev) = &self.descriptor_revision {
            fields.push(jstr("descriptor_revision", rev));
        }
        if let Some(cur) = &self.current_revision {
            fields.push(jstr("current_revision", cur));
        }
        if let Some(avail) = self.availability {
            fields.push(jstr("availability", avail.as_str()));
        }
        if let Some(conf) = self.confirmation_required {
            fields.push(jbool("confirmation_required", conf));
        }
        if let Some(schema) = &self.input_schema {
            fields.push((String::from("inputSchema"), schema.clone()));
        }
        if let Some(hint) = &self.recovery_hint {
            fields.push(jstr("recovery_hint", hint));
        }
        JsonValue::Object(fields)
    }
}

/// Response returned by [`expand_action_schemas`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaExpandResponse {
    pub actions: Vec<ExpandedActionSchema>,
    pub advisory_only: bool,
}

impl SchemaExpandResponse {
    /// Serializes this schema expansion response to compact JSON.
    pub fn to_json(&self) -> JsonValue {
        let actions = self
            .actions
            .iter()
            .map(ExpandedActionSchema::to_json)
            .collect();
        JsonValue::Object(vec![
            (String::from("actions"), JsonValue::Array(actions)),
            jbool("advisory_only", self.advisory_only),
        ])
    }

    /// Serializes this schema expansion response into an `RBus` [`Value`].
    pub fn to_rbus_value(&self) -> Value {
        json_to_value(&self.to_json()).unwrap_or(Value::Null)
    }
}

/// Expands full JSON `inputSchema` objects ONLY for authorized requested `action_ids`.
///
/// Rejects stale descriptor revisions and removed handlers explicitly without silent
/// substitution, and never reveals schema details for unauthorized actions.
pub fn expand_action_schemas(
    req: &SchemaExpandRequest,
    grants: &[GrantRecord],
    now_tick: u64,
    catalog_override: Option<&[RaiActionDescriptor]>,
) -> SchemaExpandResponse {
    let catalog = catalog_override.unwrap_or(RAI_ACTION_CATALOG);
    let mut actions = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    for raw_id in req.action_ids.iter().take(MAX_SCHEMA_EXPAND_IDS) {
        let req_id = raw_id.trim();
        if req_id.is_empty() || seen.iter().any(|s| s == req_id) {
            continue;
        }
        seen.push(String::from(req_id));

        let Some(desc) = find_descriptor_in_catalog(catalog, req_id) else {
            let unavailable =
                catalog_override.is_some() || req.expected_revisions.contains_key(req_id);
            actions.push(if unavailable {
                ExpandedActionSchema::rejected(
                    req_id,
                    SchemaExpandStatus::HandlerUnavailable,
                    "Action handler is no longer available; call action_discover to refresh authorized actions.",
                )
            } else {
                ExpandedActionSchema::rejected(
                    req_id,
                    SchemaExpandStatus::NotFound,
                    "Unknown action_id; call action_discover to find authorized actions.",
                )
            });
            continue;
        };

        let Some(tool_name) = desc.tool_name else {
            actions.push(ExpandedActionSchema {
                action_id: String::from(desc.action_id),
                tool_name: None,
                status: SchemaExpandStatus::Unsupported,
                descriptor_revision: Some(descriptor_revision(desc)),
                current_revision: None,
                availability: Some(ActionAvailability::Unsupported),
                confirmation_required: Some(false),
                input_schema: None,
                recovery_hint: Some(String::from(
                    desc.unsupported_reason
                        .unwrap_or("This OS operation is not exposed over MCP v1."),
                )),
            });
            continue;
        };

        let Some(spec) = find_tool(tool_name) else {
            actions.push(ExpandedActionSchema::rejected(
                desc.action_id,
                SchemaExpandStatus::HandlerUnavailable,
                "Backing tool handler is unavailable; call action_discover to refresh.",
            ));
            continue;
        };

        if !is_tool_permitted(spec, grants, now_tick) {
            actions.push(ExpandedActionSchema::rejected(
                req_id,
                SchemaExpandStatus::Unauthorized,
                "Action is not permitted by current live grants; call session_info or permission_request.",
            ));
            continue;
        }

        let live_rev = descriptor_revision(desc);
        let conf = tool_confirmation_required(spec, grants, now_tick);
        let avail = if conf {
            ActionAvailability::RequiresApproval
        } else {
            ActionAvailability::Available
        };
        let expected = req
            .expected_revisions
            .get(req_id)
            .or_else(|| req.expected_revisions.get(desc.action_id))
            .or_else(|| req.expected_revisions.get(tool_name));
        if let Some(exp) = expected
            && exp != &live_rev
        {
            actions.push(ExpandedActionSchema {
                action_id: String::from(desc.action_id),
                tool_name: Some(String::from(tool_name)),
                status: SchemaExpandStatus::StaleDescriptor,
                descriptor_revision: Some(live_rev.clone()),
                current_revision: Some(live_rev),
                availability: Some(avail),
                confirmation_required: Some(conf),
                input_schema: None,
                recovery_hint: Some(String::from(
                    "Descriptor revision changed; re-run action_discover and re-expand with the current revision.",
                )),
            });
            continue;
        }

        actions.push(ExpandedActionSchema {
            action_id: String::from(desc.action_id),
            tool_name: Some(String::from(tool_name)),
            status: SchemaExpandStatus::Ok,
            descriptor_revision: Some(live_rev),
            current_revision: None,
            availability: Some(avail),
            confirmation_required: Some(conf),
            input_schema: Some(spec.input_schema()),
            recovery_hint: None,
        });
    }

    SchemaExpandResponse {
        actions,
        advisory_only: true,
    }
}

/// Returns the compact MCP `tools/list` specification for opt-in `action_discover`.
pub fn action_discover_tool_spec() -> JsonValue {
    let props = vec![
        (
            String::from("query"),
            simple_prop("string", "Task keywords (<=512 bytes)"),
        ),
        (
            String::from("action_ids"),
            str_array_prop("Optional action IDs to inspect"),
        ),
        (
            String::from("effect_classes"),
            str_array_prop("Filter by effect class"),
        ),
        (
            String::from("desired_effects"),
            str_array_prop("Desired effect keywords"),
        ),
        (
            String::from("resource_scope"),
            simple_prop("string", "Target workspace path filter"),
        ),
        (
            String::from("selection"),
            simple_prop("string", "Focused file or symbol context"),
        ),
        (
            String::from("include_unsupported"),
            simple_prop("boolean", "Include unsupported OS ops"),
        ),
        (
            String::from("cursor"),
            simple_prop("integer", "Pagination offset"),
        ),
        (
            String::from("limit"),
            simple_prop("integer", "Page size (1..=10, default 6)"),
        ),
    ];
    mcp_tool_obj(
        "action_discover",
        "Discover compact summaries of authorized actions matching a task query, effect class, or resource scope.",
        props,
        &[],
    )
}

/// Returns the compact MCP `tools/list` specification for opt-in `action_schema`.
pub fn action_schema_tool_spec() -> JsonValue {
    let props = vec![
        (
            String::from("action_ids"),
            str_array_prop("1..=8 authorized action IDs to expand"),
        ),
        (
            String::from("expected_revisions"),
            simple_prop("object", "Optional map of action_id to expected revision"),
        ),
    ];
    mcp_tool_obj(
        "action_schema",
        "Expand full inputSchema definitions for up to 8 authorized action_ids with optional revision verification.",
        props,
        &["action_ids"],
    )
}

/// Encodes the opt-in `rai/v1` progressive MCP `tools/list` JSON-RPC response.
///
/// Before pairing (0 live grants at `now_tick`), retains ONLY the 3 documented session and
/// permission tools (`session_info`, `permission_request`, `permission_wait`). Once paired
/// with live grants, exposes ONLY the 5 compact bootstrap tools (`session_info`,
/// `action_discover`, `action_schema`, `permission_request`, `permission_wait`).
pub fn encode_progressive_mcp_tools_list(
    id: &McpId,
    grants: &[GrantRecord],
    now_tick: u64,
) -> String {
    let has_live = grants.iter().any(|g| is_grant_live(g, now_tick));
    let mut tools = Vec::with_capacity(if has_live { 5 } else { 3 });
    if let Some(session_info) = find_tool("session_info") {
        tools.push(tool_to_mcp_json(session_info));
    }
    if has_live {
        tools.push(action_discover_tool_spec());
        tools.push(action_schema_tool_spec());
    }
    if let Some(perm_req) = find_tool("permission_request") {
        tools.push(tool_to_mcp_json(perm_req));
    }
    if let Some(perm_wait) = find_tool("permission_wait") {
        tools.push(tool_to_mcp_json(perm_wait));
    }
    let envelope = JsonValue::Object(vec![
        jstr("jsonrpc", "2.0"),
        (String::from("id"), id.to_json()),
        (
            String::from("result"),
            JsonValue::Object(vec![(String::from("tools"), JsonValue::Array(tools))]),
        ),
    ]);
    serialize_json(&envelope)
}

fn mcp_tool_obj(
    name: &str,
    description: &str,
    properties: Vec<(String, JsonValue)>,
    required: &[&str],
) -> JsonValue {
    let req_arr = required
        .iter()
        .map(|r| JsonValue::Str(String::from(*r)))
        .collect();
    JsonValue::Object(vec![
        jstr("name", name),
        jstr("description", description),
        (
            String::from("inputSchema"),
            JsonValue::Object(vec![
                jstr("type", "object"),
                (String::from("properties"), JsonValue::Object(properties)),
                (String::from("required"), JsonValue::Array(req_arr)),
            ]),
        ),
    ])
}

fn simple_prop(ty: &str, desc: &str) -> JsonValue {
    JsonValue::Object(vec![jstr("type", ty), jstr("description", desc)])
}

fn str_array_prop(desc: &str) -> JsonValue {
    JsonValue::Object(vec![
        jstr("type", "array"),
        (
            String::from("items"),
            JsonValue::Object(vec![jstr("type", "string")]),
        ),
        jstr("description", desc),
    ])
}

fn jstr(k: &str, v: &str) -> (String, JsonValue) {
    (String::from(k), JsonValue::Str(String::from(v)))
}

fn jbool(k: &str, v: bool) -> (String, JsonValue) {
    (String::from(k), JsonValue::Bool(v))
}
