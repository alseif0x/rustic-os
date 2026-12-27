// SPDX-License-Identifier: Apache-2.0
//! Fail-closed parser, evaluator, and pretty formatter for `/etc/agents/policy`.
//!
//! Strictly enforces `ADR-0002` concrete `(agent_name / kind, scope, concrete_actions,
//! confirmation, max_ttl_ms)` rules with **zero** `Low`/`Medium`/`High`/`Total` tiers and
//! **zero** `serde` dependencies. Any syntax error, unknown directive, tier keyword,
//! invalid path/action, or invalid/indefinite TTL returns `Err(PolicyError)` and blocks
//! opening any agent session.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use rustic_rbus::{
    ActionMask, ConfirmationPolicy, ResourceScope, is_valid_service_name, normalize_workspace_path,
};

use crate::session::{AgentKind, MAX_AGENT_TTL, validate_agent_name};

/// Canonical on-disk location of the human-editable agent policy file on `RusticFS`.
pub const AGENT_POLICY_PATH: &str = "/etc/agents/policy";
/// Optional format tag accepted on a header line before the first `[rule]` section.
pub const AGENT_POLICY_FORMAT: &str = "rustic-agent-policy-v1";
/// Maximum policy file size accepted (32 KiB).
pub const MAX_POLICY_BYTES: usize = 32 * 1024;
/// Maximum number of explicit rules in one policy file.
pub const MAX_POLICY_RULES: usize = 64;
/// Maximum length of an optional `[rule <label>]` identifier.
pub const MAX_RULE_LABEL_LEN: usize = 64;

/// Concrete resource boundary authorized by an [`AgentPolicy`] rule (never global wildcard).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    /// Canonical absolute workspace folder path (excluding `/vault` and `/missions`).
    Workspace(String),
    /// Named RBus service scope (`service:<name>`).
    Service(String),
}

impl PolicyScope {
    /// Converts this validated policy scope into a broker [`ResourceScope`].
    pub fn to_resource_scope(&self) -> ResourceScope {
        match self {
            Self::Workspace(path) => ResourceScope::Workspace(path.clone()),
            Self::Service(svc) => ResourceScope::Service(svc.clone()),
        }
    }

    /// Formats the scope in canonical `/etc/agents/policy` syntax.
    pub fn as_display(&self) -> String {
        match self {
            Self::Workspace(path) => path.clone(),
            Self::Service(svc) => format!("service:{svc}"),
        }
    }

    /// Returns the workspace folder path when this rule targets a workspace scope.
    pub fn folder_scope(&self) -> Option<&str> {
        match self {
            Self::Workspace(path) => Some(path.as_str()),
            Self::Service(_) => None,
        }
    }
}

/// One explicit `ADR-0002` rule parsed from `/etc/agents/policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    pub label: String,
    pub agent_name: Option<String>,
    pub kind: Option<AgentKind>,
    pub scope: PolicyScope,
    pub actions: ActionMask,
    pub confirmation: ConfirmationPolicy,
    pub max_ttl_ms: u64,
}

impl PolicyRule {
    /// Returns `true` when this rule applies to `(agent_name, kind)`.
    pub fn matches(&self, agent_name: &str, kind: AgentKind) -> bool {
        let name_ok = self
            .agent_name
            .as_deref()
            .is_none_or(|expected| expected == agent_name);
        let kind_ok = self.kind.is_none_or(|expected| expected == kind);
        name_ok && kind_ok
    }
}

/// Parsed `/etc/agents/policy` rule set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentPolicy {
    pub rules: Vec<PolicyRule>,
}

impl AgentPolicy {
    /// Returns an empty deny-all policy (used when `/etc/agents/policy` does not exist).
    pub const fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// Returns all concrete rules matching `(agent_name, kind)`.
    pub fn matching_rules(&self, agent_name: &str, kind: AgentKind) -> Vec<&PolicyRule> {
        self.rules
            .iter()
            .filter(|rule| rule.matches(agent_name, kind))
            .collect()
    }

    /// Returns the maximum permitted TTL among matching rules, if any rule matched.
    pub fn max_ttl_for(&self, agent_name: &str, kind: AgentKind) -> Option<u64> {
        self.rules
            .iter()
            .filter(|rule| rule.matches(agent_name, kind))
            .map(|rule| rule.max_ttl_ms)
            .max()
    }
}

/// Fail-closed validation errors returned while loading or parsing `/etc/agents/policy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    InvalidUtf8,
    TooLarge,
    TooManyRules,
    SyntaxError { line: usize },
    UnknownSection { line: usize },
    DirectiveOutsideSection { line: usize },
    UnknownDirective { line: usize },
    DuplicateDirective { line: usize },
    TierForbidden { line: usize },
    InvalidAgentName { line: usize },
    InvalidKind { line: usize },
    InvalidScope { line: usize },
    InvalidAction { line: usize },
    InvalidConfirmation { line: usize },
    InvalidTtl { line: usize },
    MissingField { line: usize, field: &'static str },
}

impl PolicyError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "policy_invalid_utf8",
            Self::TooLarge => "policy_too_large",
            Self::TooManyRules => "policy_too_many_rules",
            Self::SyntaxError { .. } => "policy_syntax_error",
            Self::UnknownSection { .. } => "policy_unknown_section",
            Self::DirectiveOutsideSection { .. } => "policy_directive_outside_section",
            Self::UnknownDirective { .. } => "policy_unknown_directive",
            Self::DuplicateDirective { .. } => "policy_duplicate_directive",
            Self::TierForbidden { .. } => "policy_tier_forbidden",
            Self::InvalidAgentName { .. } => "policy_invalid_agent_name",
            Self::InvalidKind { .. } => "policy_invalid_kind",
            Self::InvalidScope { .. } => "policy_invalid_scope",
            Self::InvalidAction { .. } => "policy_invalid_action",
            Self::InvalidConfirmation { .. } => "policy_invalid_confirmation",
            Self::InvalidTtl { .. } => "policy_invalid_ttl",
            Self::MissingField { .. } => "policy_missing_field",
        }
    }

    pub fn describe(self) -> String {
        match self {
            Self::InvalidUtf8 => String::from("policy is not valid UTF-8"),
            Self::TooLarge => format!("policy exceeds {MAX_POLICY_BYTES} bytes"),
            Self::TooManyRules => format!("policy exceeds {MAX_POLICY_RULES} rules"),
            Self::SyntaxError { line } => format!("syntax error on line {line}"),
            Self::UnknownSection { line } => format!("unknown section header on line {line}"),
            Self::DirectiveOutsideSection { line } => {
                format!("directive outside [rule] section on line {line}")
            }
            Self::UnknownDirective { line } => format!("unknown directive on line {line}"),
            Self::DuplicateDirective { line } => format!("duplicate directive on line {line}"),
            Self::TierForbidden { line } => {
                format!("permission tiers (low/medium/high/total) are forbidden on line {line}")
            }
            Self::InvalidAgentName { line } => format!("invalid agent name on line {line}"),
            Self::InvalidKind { line } => format!("invalid agent kind on line {line}"),
            Self::InvalidScope { line } => format!("invalid scope on line {line}"),
            Self::InvalidAction { line } => format!("invalid concrete action on line {line}"),
            Self::InvalidConfirmation { line } => {
                format!("invalid confirmation policy on line {line}")
            }
            Self::InvalidTtl { line } => {
                format!("invalid or unbounded max_ttl_ms on line {line}")
            }
            Self::MissingField { line, field } => {
                format!("rule starting on line {line} missing required field '{field}'")
            }
        }
    }
}

struct RuleBuilder {
    start_line: usize,
    label: String,
    seen_agent: bool,
    agent_name: Option<String>,
    seen_kind: bool,
    kind: Option<AgentKind>,
    scope: Option<PolicyScope>,
    actions: Option<ActionMask>,
    seen_confirmation: bool,
    confirmation: ConfirmationPolicy,
    max_ttl_ms: Option<u64>,
}

impl RuleBuilder {
    fn new(start_line: usize, label: String) -> Self {
        Self {
            start_line,
            label,
            seen_agent: false,
            agent_name: None,
            seen_kind: false,
            kind: None,
            scope: None,
            actions: None,
            seen_confirmation: false,
            confirmation: ConfirmationPolicy::None,
            max_ttl_ms: None,
        }
    }

    fn finish(self) -> Result<PolicyRule, PolicyError> {
        let line = self.start_line;
        if !self.seen_agent && !self.seen_kind {
            return Err(PolicyError::MissingField {
                line,
                field: "agent|kind",
            });
        }
        let scope = self.scope.ok_or(PolicyError::MissingField {
            line,
            field: "scope",
        })?;
        let actions = self.actions.ok_or(PolicyError::MissingField {
            line,
            field: "actions",
        })?;
        let max_ttl_ms = self.max_ttl_ms.ok_or(PolicyError::MissingField {
            line,
            field: "max_ttl_ms",
        })?;
        Ok(PolicyRule {
            label: self.label,
            agent_name: self.agent_name,
            kind: self.kind,
            scope,
            actions,
            confirmation: self.confirmation,
            max_ttl_ms,
        })
    }
}

/// Parses raw `/etc/agents/policy` bytes with strict fail-closed validation.
pub fn parse_policy_bytes(raw: &[u8]) -> Result<AgentPolicy, PolicyError> {
    if raw.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::TooLarge);
    }
    let text = core::str::from_utf8(raw).map_err(|_| PolicyError::InvalidUtf8)?;
    parse_policy(text)
}

/// Parses `/etc/agents/policy` text with strict fail-closed validation.
pub fn parse_policy(raw: &str) -> Result<AgentPolicy, PolicyError> {
    if raw.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::TooLarge);
    }
    let mut rules: Vec<PolicyRule> = Vec::new();
    let mut current: Option<RuleBuilder> = None;
    let mut seen_format = false;

    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return Err(PolicyError::SyntaxError { line: line_no });
            };
            let header = inner.trim();
            if header.is_empty() || header.contains('[') || header.contains(']') {
                return Err(PolicyError::SyntaxError { line: line_no });
            }
            let label = if header == "rule" {
                format!("rule-{}", rules.len() + 1)
            } else if let Some(rest) = header.strip_prefix("rule ") {
                let lbl = rest.trim();
                if lbl.is_empty()
                    || lbl.len() > MAX_RULE_LABEL_LEN
                    || lbl.chars().any(char::is_control)
                {
                    return Err(PolicyError::SyntaxError { line: line_no });
                }
                String::from(lbl)
            } else {
                return Err(PolicyError::UnknownSection { line: line_no });
            };

            if let Some(prev) = current.take() {
                rules.push(prev.finish()?);
            }
            if rules.len() >= MAX_POLICY_RULES {
                return Err(PolicyError::TooManyRules);
            }
            current = Some(RuleBuilder::new(line_no, label));
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(PolicyError::SyntaxError { line: line_no });
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        if matches!(
            key,
            "tier" | "level" | "trust" | "trust_level" | "permission_level" | "preset"
        ) {
            return Err(PolicyError::TierForbidden { line: line_no });
        }

        let Some(builder) = current.as_mut() else {
            if key == "format" && !seen_format {
                if val != AGENT_POLICY_FORMAT {
                    return Err(PolicyError::SyntaxError { line: line_no });
                }
                seen_format = true;
                continue;
            }
            return Err(PolicyError::DirectiveOutsideSection { line: line_no });
        };

        match key {
            "agent" => {
                if builder.seen_agent {
                    return Err(PolicyError::DuplicateDirective { line: line_no });
                }
                builder.seen_agent = true;
                if val == "*" {
                    builder.agent_name = None;
                } else {
                    let clean = validate_agent_name(val)
                        .map_err(|_| PolicyError::InvalidAgentName { line: line_no })?;
                    builder.agent_name = Some(clean);
                }
            }
            "kind" => {
                if builder.seen_kind {
                    return Err(PolicyError::DuplicateDirective { line: line_no });
                }
                builder.seen_kind = true;
                if val == "*" {
                    builder.kind = None;
                } else {
                    let parsed =
                        AgentKind::parse(val).ok_or(PolicyError::InvalidKind { line: line_no })?;
                    builder.kind = Some(parsed);
                }
            }
            "scope" => {
                if builder.scope.is_some() {
                    return Err(PolicyError::DuplicateDirective { line: line_no });
                }
                builder.scope = Some(parse_policy_scope(val, line_no)?);
            }
            "actions" => {
                if builder.actions.is_some() {
                    return Err(PolicyError::DuplicateDirective { line: line_no });
                }
                builder.actions = Some(parse_concrete_actions(val, line_no)?);
            }
            "confirmation" => {
                if builder.seen_confirmation {
                    return Err(PolicyError::DuplicateDirective { line: line_no });
                }
                builder.seen_confirmation = true;
                builder.confirmation = match val {
                    "none" => ConfirmationPolicy::None,
                    "required" => ConfirmationPolicy::Required,
                    _ => return Err(PolicyError::InvalidConfirmation { line: line_no }),
                };
            }
            "max_ttl_ms" => {
                if builder.max_ttl_ms.is_some() {
                    return Err(PolicyError::DuplicateDirective { line: line_no });
                }
                let ttl = val
                    .parse::<u64>()
                    .map_err(|_| PolicyError::InvalidTtl { line: line_no })?;
                if ttl == 0 || ttl > MAX_AGENT_TTL {
                    return Err(PolicyError::InvalidTtl { line: line_no });
                }
                builder.max_ttl_ms = Some(ttl);
            }
            _ => return Err(PolicyError::UnknownDirective { line: line_no }),
        }
    }

    if let Some(last) = current.take() {
        rules.push(last.finish()?);
    }

    Ok(AgentPolicy { rules })
}

fn parse_policy_scope(val: &str, line: usize) -> Result<PolicyScope, PolicyError> {
    if val.is_empty() || val == "*" || val.eq_ignore_ascii_case("global") {
        return Err(PolicyError::InvalidScope { line });
    }
    if let Some(svc) = val.strip_prefix("service:") {
        if !is_valid_service_name(svc) {
            return Err(PolicyError::InvalidScope { line });
        }
        return Ok(PolicyScope::Service(String::from(svc)));
    }
    let norm = normalize_workspace_path(val).map_err(|_| PolicyError::InvalidScope { line })?;
    if norm == "/vault"
        || norm.starts_with("/vault/")
        || norm == "/missions"
        || norm.starts_with("/missions/")
    {
        return Err(PolicyError::InvalidScope { line });
    }
    Ok(PolicyScope::Workspace(norm))
}

fn parse_concrete_actions(val: &str, line: usize) -> Result<ActionMask, PolicyError> {
    if val.is_empty() {
        return Err(PolicyError::InvalidAction { line });
    }
    let mut mask = ActionMask::NONE;
    for raw_tok in val.split(',') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            return Err(PolicyError::InvalidAction { line });
        }
        let bit = match tok {
            "discover" => ActionMask::DISCOVER,
            "read" => ActionMask::READ,
            "write" => ActionMask::WRITE,
            "create" => ActionMask::CREATE,
            "delete" => ActionMask::DELETE,
            "snapshot" => ActionMask::SNAPSHOT,
            "rollback" => ActionMask::ROLLBACK,
            "exec" => ActionMask::EXEC,
            "audit_read" => ActionMask::AUDIT_READ,
            "admin" => ActionMask::ADMIN,
            "low" | "medium" | "high" | "total" | "observe" | "work" | "all" | "*" => {
                return Err(PolicyError::TierForbidden { line });
            }
            _ => return Err(PolicyError::InvalidAction { line }),
        };
        mask |= bit;
    }
    if mask.is_empty() {
        return Err(PolicyError::InvalidAction { line });
    }
    Ok(mask)
}

/// Formats an [`ActionMask`] as canonical comma-separated concrete action names.
pub fn format_action_mask(mask: ActionMask) -> String {
    const NAMES: [(ActionMask, &str); 10] = [
        (ActionMask::DISCOVER, "discover"),
        (ActionMask::READ, "read"),
        (ActionMask::WRITE, "write"),
        (ActionMask::CREATE, "create"),
        (ActionMask::DELETE, "delete"),
        (ActionMask::SNAPSHOT, "snapshot"),
        (ActionMask::ROLLBACK, "rollback"),
        (ActionMask::EXEC, "exec"),
        (ActionMask::AUDIT_READ, "audit_read"),
        (ActionMask::ADMIN, "admin"),
    ];
    let mut out = String::new();
    for (bit, name) in NAMES {
        if mask.contains(bit) {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(name);
        }
    }
    out
}

/// Pretty-formats an [`AgentPolicy`] into canonical human-visible `/etc/agents/policy` text
/// that round-trips cleanly through [`parse_policy`].
pub fn render_policy(policy: &AgentPolicy) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "format = {AGENT_POLICY_FORMAT}");
    if policy.rules.is_empty() {
        let _ = writeln!(out, "# no rules configured (deny-all for auto-grants)");
        return out;
    }
    for rule in &policy.rules {
        let _ = writeln!(out);
        let _ = writeln!(out, "[rule {}]", rule.label);
        if let Some(ref agent) = rule.agent_name {
            let _ = writeln!(out, "agent = {agent}");
        } else {
            let _ = writeln!(out, "agent = *");
        }
        if let Some(kind) = rule.kind {
            let _ = writeln!(out, "kind = {}", kind.as_str());
        } else {
            let _ = writeln!(out, "kind = *");
        }
        let _ = writeln!(out, "scope = {}", rule.scope.as_display());
        let _ = writeln!(out, "actions = {}", format_action_mask(rule.actions));
        let conf = match rule.confirmation {
            ConfirmationPolicy::None => "none",
            ConfirmationPolicy::Required => "required",
        };
        let _ = writeln!(out, "confirmation = {conf}");
        let _ = writeln!(out, "max_ttl_ms = {}", rule.max_ttl_ms);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_matches_and_round_trips_concrete_adr0002_policy() {
        let text = "\
# RusticOS explicit ADR-0002 policy
format = rustic-agent-policy-v1

[rule claude-work]
agent = claude-code
kind = external_mcp
scope = /work/project
actions = read, write, snapshot
confirmation = none
max_ttl_ms = 3600000

[rule assistant-docs]
kind = internal_assistant
scope = /work/docs
actions = read
confirmation = required
max_ttl_ms = 600000

[rule claude-mission]
agent = claude-code
kind = external_mcp
scope = service:mission
actions = read, snapshot
max_ttl_ms = 3600000
";
        let policy = parse_policy(text).unwrap();
        assert_eq!(policy.rules.len(), 3);

        let matched = policy.matching_rules("claude-code", AgentKind::ExternalMcp);
        assert_eq!(matched.len(), 2);
        assert_eq!(
            matched[0].scope,
            PolicyScope::Workspace(String::from("/work/project"))
        );
        assert_eq!(
            matched[0].actions,
            ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT
        );
        assert_eq!(
            matched[1].scope,
            PolicyScope::Service(String::from("mission"))
        );
        assert_eq!(
            policy.max_ttl_for("claude-code", AgentKind::ExternalMcp),
            Some(3_600_000)
        );

        // Wrong kind or wrong name gets zero rules.
        assert!(
            policy
                .matching_rules("claude-code", AgentKind::Custom)
                .is_empty()
        );
        assert!(
            policy
                .matching_rules("stranger", AgentKind::ExternalMcp)
                .is_empty()
        );

        let assist = policy.matching_rules("any-name", AgentKind::InternalAssistant);
        assert_eq!(assist.len(), 1);
        assert_eq!(assist[0].confirmation, ConfirmationPolicy::Required);

        // Pretty-formatted output parses back identically.
        let rendered = render_policy(&policy);
        let reparsed = parse_policy(&rendered).unwrap();
        assert_eq!(reparsed, policy);
    }

    #[test]
    fn corrupt_policy_fails_closed_on_tiers_unknown_keys_bad_paths_and_unbounded_ttl() {
        let cases = [
            (
                "[rule bad]\nagent = a\ntier = high\nscope = /work\nactions = read\nmax_ttl_ms = 1000\n",
                PolicyError::TierForbidden { line: 3 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = medium\nmax_ttl_ms = 1000\n",
                PolicyError::TierForbidden { line: 4 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = all\nmax_ttl_ms = 1000\n",
                PolicyError::TierForbidden { line: 4 },
            ),
            (
                "[rule bad]\nagent = a\nunknown_key = 1\nscope = /work\nactions = read\nmax_ttl_ms = 1000\n",
                PolicyError::UnknownDirective { line: 3 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work/../etc\nactions = read\nmax_ttl_ms = 1000\n",
                PolicyError::InvalidScope { line: 3 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /vault\nactions = read\nmax_ttl_ms = 1000\n",
                PolicyError::InvalidScope { line: 3 },
            ),
            (
                "[rule bad]\nagent = a\nscope = *\nactions = read\nmax_ttl_ms = 1000\n",
                PolicyError::InvalidScope { line: 3 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = read\nmax_ttl_ms = 0\n",
                PolicyError::InvalidTtl { line: 5 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = read\nmax_ttl_ms = infinite\n",
                PolicyError::InvalidTtl { line: 5 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = read\nmax_ttl_ms = 999999999\n",
                PolicyError::InvalidTtl { line: 5 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = read\n",
                PolicyError::MissingField {
                    line: 1,
                    field: "max_ttl_ms",
                },
            ),
            (
                "agent = orphan\n",
                PolicyError::DirectiveOutsideSection { line: 1 },
            ),
            (
                "[allow bad]\nagent = a\n",
                PolicyError::UnknownSection { line: 1 },
            ),
            (
                "[rule bad]\nagent = a\nscope = /work\nactions = read\nconfirmation = auto\nmax_ttl_ms = 1000\n",
                PolicyError::InvalidConfirmation { line: 5 },
            ),
        ];
        for (src, expected) in cases {
            assert_eq!(parse_policy(src), Err(expected), "input:\n{src}");
        }
    }
}
