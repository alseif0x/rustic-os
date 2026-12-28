// SPDX-License-Identifier: Apache-2.0
//! Permission-scoped progressive action discovery and on-demand schema expansion (`#363`).
//!
//! Opt-in `rai/v1` progressive MCP clients receive a tiny 5-tool bootstrap surface
//! (`session_info`, `action_discover`, `action_schema`, `permission_request`, `permission_wait`
//! — or only the 3 documented session/permission tools before pairing) instead of all 20 full
//! JSON Schemas upfront. Real tools are filtered strictly by live `ADR-0002` grants at
//! `now_tick`, confirmation gates are never hidden, stale descriptor revisions fail closed
//! with bounded recovery hints, and unexposed OS operations are reported honestly.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;

use rustic_rbus::{
    GrantRecord, JsonValue, ResourceScope, Value, json_to_value, normalize_workspace_path,
};

use crate::catalog::{ToolGroup, find_tool, is_grant_live, is_tool_permitted};
pub use crate::rai_catalog::{
    ActionAvailability, EffectClass, ExecutionDomain, RAI_ACTION_CATALOG, RaiActionDescriptor,
    descriptor_revision, find_action_descriptor, find_descriptor_in_catalog,
};
pub use crate::rai_schema::{
    ExpandedActionSchema, MAX_SCHEMA_EXPAND_IDS, SchemaExpandRequest, SchemaExpandResponse,
    SchemaExpandStatus, action_discover_tool_spec, action_schema_tool_spec,
    encode_progressive_mcp_tools_list, expand_action_schemas,
};
use crate::rai_session::tool_confirmation_required;

/// Maximum UTF-8 byte length accepted for an `action_discover` query string or filter payload.
pub const MAX_DISCOVER_QUERY_BYTES: usize = 512;
/// Hard ceiling on page size returned by `action_discover`.
pub const MAX_DISCOVER_LIMIT: usize = 10;
/// Default page size returned by `action_discover`.
pub const DEFAULT_DISCOVER_LIMIT: usize = 6;

/// Errors returned when validating an `action_discover` or `action_schema` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiscoverError {
    QueryTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    InvalidQuery(String),
}

impl DiscoverError {
    /// Returns a stable machine-readable error tag.
    pub const fn code_str(&self) -> &'static str {
        match self {
            Self::QueryTooLarge { .. } => "query_too_large",
            Self::InvalidQuery(_) => "invalid_query",
        }
    }

    /// Returns a bounded recovery hint guiding the agent without broadening access.
    pub fn recovery_hint(&self) -> String {
        match self {
            Self::QueryTooLarge { max_bytes, .. } => format!(
                "Shorten the discovery query to <= {max_bytes} bytes or pass explicit action_ids."
            ),
            Self::InvalidQuery(_) => String::from(
                "Pass valid discovery filters (query <= 512 bytes, limit 1..=10, action_ids <= 8).",
            ),
        }
    }

    /// Serializes this error with its recovery hint for MCP tool responses.
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            jbool("ok", false),
            jstr("error", self.code_str()),
            jstr("message", &format!("{self}")),
            jstr("recovery_hint", &self.recovery_hint()),
        ])
    }
}

impl fmt::Display for DiscoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueryTooLarge {
                actual_bytes,
                max_bytes,
            } => write!(
                f,
                "discovery query is {actual_bytes} bytes, exceeding maximum {max_bytes} bytes"
            ),
            Self::InvalidQuery(msg) => write!(f, "invalid discovery query: {msg}"),
        }
    }
}

impl core::error::Error for DiscoverError {}

/// Typed query input for [`discover_actions`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoverQuery {
    pub query: Option<String>,
    pub action_ids: Vec<String>,
    pub effect_classes: Vec<EffectClass>,
    pub desired_effects: Vec<String>,
    pub resource_scope: Option<String>,
    pub selection: Option<String>,
    pub include_unsupported: bool,
    pub cursor: usize,
    pub limit: Option<usize>,
}

impl DiscoverQuery {
    /// Parses a JSON arguments object from MCP `action_discover` into a validated [`DiscoverQuery`].
    pub fn from_json(arguments: &JsonValue) -> Result<Self, DiscoverError> {
        if arguments.as_object().is_none() {
            return Err(inv("arguments must be a JSON object"));
        }
        let query = extract_opt_string(arguments, "query")?;
        let resource_scope = extract_opt_string(arguments, "resource_scope")?;
        let selection = extract_opt_string(arguments, "selection")?;
        let action_ids = extract_opt_string_list(arguments, "action_ids")?;
        let desired_effects = extract_opt_string_list(arguments, "desired_effects")?;
        let mut effect_classes = Vec::new();
        for raw in extract_opt_string_list(arguments, "effect_classes")? {
            let parsed = EffectClass::parse(&raw).ok_or_else(|| {
                DiscoverError::InvalidQuery(format!("unknown effect_class '{raw}'"))
            })?;
            effect_classes.push(parsed);
        }
        let include_unsupported = match arguments.get("include_unsupported") {
            None | Some(JsonValue::Null) => false,
            Some(JsonValue::Bool(b)) => *b,
            Some(_) => return Err(inv("include_unsupported must be a boolean")),
        };
        let cursor = match arguments.get("cursor") {
            None | Some(JsonValue::Null) => 0usize,
            Some(JsonValue::Int(n)) if *n >= 0 => usize::try_from(*n).unwrap_or(usize::MAX),
            Some(JsonValue::Str(s)) => s
                .trim()
                .parse::<usize>()
                .map_err(|_| inv("cursor must be a non-negative integer or decimal string"))?,
            Some(_) => return Err(inv("cursor must be a non-negative integer")),
        };
        let limit = match arguments.get("limit") {
            None | Some(JsonValue::Null) => None,
            Some(val) => {
                let n = val
                    .as_u64()
                    .ok_or_else(|| inv("limit must be a positive integer"))?;
                if n == 0 {
                    return Err(inv("limit must be positive"));
                }
                Some(usize::try_from(n).unwrap_or(MAX_DISCOVER_LIMIT))
            }
        };
        Ok(Self {
            query,
            action_ids,
            effect_classes,
            desired_effects,
            resource_scope,
            selection,
            include_unsupported,
            cursor,
            limit,
        })
    }
}

/// Compact summary item returned by [`discover_actions`] (no full `inputSchema`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredActionItem {
    pub action_id: String,
    pub tool_name: Option<String>,
    pub group: Option<&'static str>,
    pub summary: String,
    pub effect_class: EffectClass,
    pub execution_domain: ExecutionDomain,
    pub availability: ActionAvailability,
    pub confirmation_required: bool,
    pub descriptor_revision: String,
    pub unsupported_reason: Option<String>,
    pub score: u32,
}

impl DiscoveredActionItem {
    /// Serializes this summary item to compact JSON.
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            jstr("action_id", &self.action_id),
            jopt_str("tool_name", self.tool_name.as_deref()),
            jopt_str("group", self.group),
            jstr("summary", &self.summary),
            jstr("effect_class", self.effect_class.as_str()),
            jstr("execution_domain", self.execution_domain.as_str()),
            jstr("availability", self.availability.as_str()),
            jbool("confirmation_required", self.confirmation_required),
            jstr("descriptor_revision", &self.descriptor_revision),
        ];
        if let Some(reason) = &self.unsupported_reason {
            fields.push(jstr("unsupported_reason", reason));
        }
        JsonValue::Object(fields)
    }
}

/// Paginated response returned by [`discover_actions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoverResponse {
    pub items: Vec<DiscoveredActionItem>,
    pub total_matched: usize,
    pub cursor: usize,
    pub next_cursor: Option<usize>,
    pub ambiguous: bool,
    pub clarification_hint: Option<String>,
    pub advisory_only: bool,
}

impl DiscoverResponse {
    /// Serializes this discovery response to compact JSON.
    pub fn to_json(&self) -> JsonValue {
        let items = self
            .items
            .iter()
            .map(DiscoveredActionItem::to_json)
            .collect();
        JsonValue::Object(vec![
            (String::from("items"), JsonValue::Array(items)),
            jint("total_matched", self.total_matched as i64),
            jint("cursor", self.cursor as i64),
            (
                String::from("next_cursor"),
                self.next_cursor
                    .map_or(JsonValue::Null, |n| JsonValue::Int(n as i64)),
            ),
            jbool("ambiguous", self.ambiguous),
            jopt_str("clarification_hint", self.clarification_hint.as_deref()),
            jbool("advisory_only", self.advisory_only),
        ])
    }

    /// Serializes this discovery response into an `RBus` [`Value`].
    pub fn to_rbus_value(&self) -> Value {
        json_to_value(&self.to_json()).unwrap_or(Value::Null)
    }
}

/// Discovers authorized action summaries deterministically against live `grants` at `now_tick`.
pub fn discover_actions(
    query: &DiscoverQuery,
    grants: &[GrantRecord],
    now_tick: u64,
    catalog_override: Option<&[RaiActionDescriptor]>,
) -> Result<DiscoverResponse, DiscoverError> {
    validate_query_bounds(query)?;
    let effective_limit = query
        .limit
        .unwrap_or(DEFAULT_DISCOVER_LIMIT)
        .clamp(1, MAX_DISCOVER_LIMIT);
    let catalog = catalog_override.unwrap_or(RAI_ACTION_CATALOG);
    let scope_authorized = check_resource_scope(query.resource_scope.as_deref(), grants, now_tick);

    // Build authorized candidate pool (unauthorized real tools are NEVER included).
    let mut eligible: Vec<(&RaiActionDescriptor, ActionAvailability, bool)> = Vec::new();
    for desc in catalog {
        if let Some(tool_name) = desc.tool_name {
            let Some(spec) = find_tool(tool_name) else {
                continue;
            };
            if !is_tool_permitted(spec, grants, now_tick) {
                continue;
            }
            if spec.requirement.requires_workspace && scope_authorized == Some(false) {
                continue;
            }
            let conf = tool_confirmation_required(spec, grants, now_tick);
            let avail = if conf {
                ActionAvailability::RequiresApproval
            } else {
                ActionAvailability::Available
            };
            eligible.push((desc, avail, conf));
        } else {
            let requested = query
                .action_ids
                .iter()
                .any(|id| id.trim().eq_ignore_ascii_case(desc.action_id));
            if query.include_unsupported || requested {
                eligible.push((desc, ActionAvailability::Unsupported, false));
            }
        }
    }

    let query_tokens = collect_query_tokens(query);
    let has_ids = !query.action_ids.is_empty();
    let has_effects = !query.effect_classes.is_empty();
    let has_text = !query_tokens.is_empty();
    let raw_intent = query.query.as_deref().is_some_and(|s| !s.trim().is_empty())
        || !query.desired_effects.is_empty()
        || query
            .selection
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let mut matched = Vec::new();
    for &(desc, avail, conf) in &eligible {
        if has_ids
            && !query.action_ids.iter().any(|req| {
                let t = req.trim();
                t.eq_ignore_ascii_case(desc.action_id)
                    || desc.tool_name.is_some_and(|tn| t.eq_ignore_ascii_case(tn))
            })
        {
            continue;
        }
        if has_effects && !query.effect_classes.contains(&desc.effect_class) {
            continue;
        }
        let mut score = if has_ids { 1000u32 } else { 0u32 };
        if has_effects {
            score = score.saturating_add(40);
        }
        if has_text {
            let text_score = score_descriptor(desc, &query_tokens);
            if text_score == 0 && !has_ids {
                continue;
            }
            score = score.saturating_add(text_score);
        } else if !has_ids && !has_effects {
            score = default_priority_score(desc);
        }
        matched.push(build_item(desc, avail, conf, score));
    }

    let mut ambiguous = false;
    let mut clarification_hint = None;
    if !has_ids && !has_effects && !raw_intent {
        ambiguous = true;
        clarification_hint = Some(String::from(
            "Query was empty; specify task keywords, action_ids, or effect_classes to narrow authorized actions.",
        ));
    } else if !has_ids && matched.is_empty() {
        ambiguous = true;
        clarification_hint = Some(String::from(
            "Query was ambiguous or matched no authorized actions; refine keywords, pass action_ids, or set include_unsupported=true for unexposed OS operations.",
        ));
        for &(desc, avail, conf) in &eligible {
            if has_effects && !query.effect_classes.contains(&desc.effect_class) {
                continue;
            }
            if desc.tool_name.is_none() && !query.include_unsupported {
                continue;
            }
            matched.push(build_item(desc, avail, conf, default_priority_score(desc)));
        }
    } else if has_ids && matched.is_empty() {
        clarification_hint = Some(String::from(
            "None of the requested action_ids are authorized in the current session.",
        ));
    }

    matched.sort_by(|a, b| {
        (Reverse(a.score), a.action_id.as_str()).cmp(&(Reverse(b.score), b.action_id.as_str()))
    });

    let total_matched = matched.len();
    let start = query.cursor.min(total_matched);
    let end = start.saturating_add(effective_limit).min(total_matched);
    let next_cursor = (end < total_matched).then_some(end);

    Ok(DiscoverResponse {
        items: matched[start..end].to_vec(),
        total_matched,
        cursor: start,
        next_cursor,
        ambiguous,
        clarification_hint,
        advisory_only: true,
    })
}

fn check_resource_scope(
    raw_scope: Option<&str>,
    grants: &[GrantRecord],
    now_tick: u64,
) -> Option<bool> {
    let raw = raw_scope?;
    let Ok(norm) = normalize_workspace_path(raw.trim()) else {
        return Some(false);
    };
    let target = ResourceScope::Workspace(norm);
    Some(
        grants
            .iter()
            .any(|g| is_grant_live(g, now_tick) && g.scope.covers(&target)),
    )
}

fn validate_query_bounds(query: &DiscoverQuery) -> Result<(), DiscoverError> {
    let check = |len: usize| -> Result<(), DiscoverError> {
        if len > MAX_DISCOVER_QUERY_BYTES {
            return Err(DiscoverError::QueryTooLarge {
                actual_bytes: len,
                max_bytes: MAX_DISCOVER_QUERY_BYTES,
            });
        }
        Ok(())
    };
    if let Some(q) = &query.query {
        check(q.len())?;
    }
    if let Some(scope) = &query.resource_scope {
        check(scope.len())?;
    }
    if let Some(sel) = &query.selection {
        check(sel.len())?;
    }
    check(query.action_ids.iter().map(String::len).sum())?;
    check(query.desired_effects.iter().map(String::len).sum())?;
    if query.limit == Some(0) {
        return Err(inv("limit must be positive"));
    }
    Ok(())
}

fn build_item(
    desc: &RaiActionDescriptor,
    availability: ActionAvailability,
    confirmation_required: bool,
    score: u32,
) -> DiscoveredActionItem {
    DiscoveredActionItem {
        action_id: String::from(desc.action_id),
        tool_name: desc.tool_name.map(String::from),
        group: desc.group.map(ToolGroup::as_str),
        summary: String::from(desc.summary),
        effect_class: desc.effect_class,
        execution_domain: desc.execution_domain,
        availability,
        confirmation_required,
        descriptor_revision: descriptor_revision(desc),
        unsupported_reason: desc.unsupported_reason.map(String::from),
        score,
    }
}

fn collect_query_tokens(query: &DiscoverQuery) -> Vec<String> {
    let mut tokens = Vec::new();
    if let Some(q) = &query.query {
        push_tokens(q, &mut tokens);
    }
    for eff in &query.desired_effects {
        push_tokens(eff, &mut tokens);
    }
    if let Some(sel) = &query.selection {
        push_tokens(sel, &mut tokens);
    }
    tokens.sort();
    tokens.dedup();
    tokens
}

fn push_tokens(raw: &str, out: &mut Vec<String>) {
    let mut current = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            let tok = core::mem::take(&mut current);
            emit_token_parts(&tok, out);
        }
    }
    if !current.is_empty() {
        emit_token_parts(&current, out);
    }
}

fn emit_token_parts(tok: &str, out: &mut Vec<String>) {
    if !is_stop_word(tok) && tok.len() >= 2 {
        out.push(String::from(tok));
    }
    if tok.contains('.') || tok.contains('_') {
        for part in tok.split(['.', '_']) {
            if !is_stop_word(part) && part.len() >= 2 {
                out.push(String::from(part));
            }
        }
    }
}

fn is_stop_word(tok: &str) -> bool {
    const STOPS: &[&str] = &[
        "a",
        "an",
        "the",
        "to",
        "in",
        "of",
        "for",
        "and",
        "or",
        "with",
        "on",
        "at",
        "by",
        "my",
        "is",
        "it",
        "be",
        "do",
        "please",
        "help",
        "something",
        "anything",
    ];
    STOPS.contains(&tok)
}

fn score_descriptor(desc: &RaiActionDescriptor, tokens: &[String]) -> u32 {
    let mut total = 0u32;
    let action_parts: Vec<&str> = desc.action_id.split('.').collect();
    let effect_str = desc.effect_class.as_str();
    let group_str = desc.group.map(ToolGroup::as_str);

    for tok in tokens {
        let t = tok.as_str();
        if t == desc.action_id || desc.tool_name == Some(t) {
            total = total.saturating_add(160);
            continue;
        }
        if t == effect_str {
            total = total.saturating_add(80);
            continue;
        }
        if action_parts.contains(&t) {
            total = total.saturating_add(90);
        }
        if desc.keywords.contains(&t) {
            total = total.saturating_add(60);
        } else if group_str == Some(t) {
            total = total.saturating_add(35);
        } else if t.len() >= 4
            && desc
                .keywords
                .iter()
                .any(|kw| kw.starts_with(t) || t.starts_with(kw))
        {
            total = total.saturating_add(25);
        }
    }
    total
}

fn default_priority_score(desc: &RaiActionDescriptor) -> u32 {
    match desc.action_id {
        "files.search" => 90,
        "files.read" => 85,
        "files.edit" => 80,
        "mission.open" => 75,
        "runs.start" => 70,
        "session.info" => 65,
        "permissions.request" => 60,
        _ => {
            if desc.tool_name.is_some() {
                50
            } else {
                10
            }
        }
    }
}

fn jstr(k: &str, v: &str) -> (String, JsonValue) {
    (String::from(k), JsonValue::Str(String::from(v)))
}

fn jopt_str(k: &str, v: Option<&str>) -> (String, JsonValue) {
    (
        String::from(k),
        v.map_or(JsonValue::Null, |s| JsonValue::Str(String::from(s))),
    )
}

fn jbool(k: &str, v: bool) -> (String, JsonValue) {
    (String::from(k), JsonValue::Bool(v))
}

fn jint(k: &str, v: i64) -> (String, JsonValue) {
    (String::from(k), JsonValue::Int(v))
}

fn inv(msg: &str) -> DiscoverError {
    DiscoverError::InvalidQuery(String::from(msg))
}

fn extract_opt_string(obj: &JsonValue, key: &str) -> Result<Option<String>, DiscoverError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(DiscoverError::InvalidQuery(format!(
            "field '{key}' must be a string"
        ))),
    }
}

pub(crate) fn extract_opt_string_list(
    obj: &JsonValue,
    key: &str,
) -> Result<Vec<String>, DiscoverError> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(DiscoverError::InvalidQuery(format!(
                        "field '{key}' must contain only strings"
                    )));
                };
                out.push(String::from(s));
            }
            Ok(out)
        }
        Some(_) => Err(DiscoverError::InvalidQuery(format!(
            "field '{key}' must be an array of strings"
        ))),
    }
}
