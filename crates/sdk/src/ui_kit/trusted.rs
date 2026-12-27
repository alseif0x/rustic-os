// SPDX-License-Identifier: Apache-2.0
//! Trusted System Prompt RBus helpers and event-origin (`InputOrigin`) parsers for RusticOS
//! Ring-3 apps (`PR 9` / Phase F3b).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::rbus::{CallRequest, Value};

/// Compositor IPC opcode constants for trusted system prompts (lockstep with
/// `apps/compositor/src/wire/trusted.rs` and `apps/rbus-broker/src/ui_client/trusted.rs`).
pub const UI_OP_TRUSTED_PROMPT_SHOW: u64 = 36;
pub const UI_OP_TRUSTED_PROMPT_POLL: u64 = 37;
pub const UI_OP_TRUSTED_PROMPT_DISMISS: u64 = 38;

/// Provenance of a UI event reported by `ui.poll_event`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InputOrigin {
    #[default]
    Hardware = 0,
    Synthetic = 1,
}

impl InputOrigin {
    /// Parses `"hardware"` or `"synthetic"` (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("hardware") {
            Some(Self::Hardware)
        } else if raw.eq_ignore_ascii_case("synthetic") {
            Some(Self::Synthetic)
        } else {
            None
        }
    }

    /// Canonical lowercase label (`"hardware"` or `"synthetic"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Synthetic => "synthetic",
        }
    }

    /// Returns `true` strictly when this event came from physical hardware input.
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::Hardware)
    }
}

/// Parses `(origin, synthetic_admin)` from a `ui.poll_event` RBus payload.
///
/// Missing `"origin"` defaults to `(InputOrigin::Hardware, false)` for backwards compatibility
/// with legacy host mocks that do not populate the provenance field.
pub fn parse_event_origin(payload: &Value) -> (InputOrigin, bool) {
    let origin = payload
        .get("origin")
        .and_then(Value::as_str)
        .and_then(InputOrigin::parse)
        .unwrap_or(InputOrigin::Hardware);
    let synthetic_admin = payload
        .get("synthetic_admin")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    (origin, synthetic_admin)
}

/// Specification for invoking admin-only `ui.trusted_prompt_show`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedPromptSpec {
    pub prompt_id: u64,
    pub kind: String,
    pub title: String,
    pub actor: String,
    pub action_summary: String,
    pub detail_lines: Vec<String>,
    pub agent_reason: Option<String>,
    pub digest_short: String,
    pub allow_label: String,
    pub deny_label: String,
    pub created_ms: u64,
}

/// Builds an admin-only `ui.trusted_prompt_show` RBus [`CallRequest`].
pub fn trusted_prompt_show_request(spec: &TrustedPromptSpec) -> CallRequest {
    let mut args = vec![
        (String::from("kind"), Value::Str(spec.kind.clone())),
        (String::from("title"), Value::Str(spec.title.clone())),
        (String::from("actor"), Value::Str(spec.actor.clone())),
        (
            String::from("action_summary"),
            Value::Str(spec.action_summary.clone()),
        ),
    ];
    if spec.prompt_id != 0 {
        args.push((String::from("prompt_id"), Value::U64(spec.prompt_id)));
    }
    if !spec.detail_lines.is_empty() {
        args.push((
            String::from("detail_lines"),
            Value::List(
                spec.detail_lines
                    .iter()
                    .map(|l| Value::Str(l.clone()))
                    .collect(),
            ),
        ));
    }
    if let Some(ref reason) = spec.agent_reason {
        args.push((String::from("agent_reason"), Value::Str(reason.clone())));
    }
    if !spec.digest_short.is_empty() {
        args.push((
            String::from("digest_short"),
            Value::Str(spec.digest_short.clone()),
        ));
    }
    if !spec.allow_label.is_empty() {
        args.push((
            String::from("allow_label"),
            Value::Str(spec.allow_label.clone()),
        ));
    }
    if !spec.deny_label.is_empty() {
        args.push((
            String::from("deny_label"),
            Value::Str(spec.deny_label.clone()),
        ));
    }
    if spec.created_ms != 0 {
        args.push((String::from("created_ms"), Value::U64(spec.created_ms)));
    }
    CallRequest {
        service: String::from("ui"),
        action: String::from("trusted_prompt_show"),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds an admin-only `ui.trusted_prompt_poll` RBus [`CallRequest`].
pub fn trusted_prompt_poll_request() -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from("trusted_prompt_poll"),
        resource: String::from("service:ui"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds an admin-only `ui.trusted_prompt_dismiss` RBus [`CallRequest`].
pub fn trusted_prompt_dismiss_request(prompt_id: Option<u64>) -> CallRequest {
    let mut args = Vec::new();
    if let Some(id) = prompt_id {
        args.push((String::from("prompt_id"), Value::U64(id)));
    }
    CallRequest {
        service: String::from("ui"),
        action: String::from("trusted_prompt_dismiss"),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_origin_and_trusted_prompt_requests_build_cleanly() {
        assert_eq!(
            parse_event_origin(&Value::Null),
            (InputOrigin::Hardware, false)
        );
        let syn = Value::Map(vec![
            (
                String::from("origin"),
                Value::Str(String::from("synthetic")),
            ),
            (String::from("synthetic_admin"), Value::Bool(false)),
        ]);
        assert_eq!(parse_event_origin(&syn), (InputOrigin::Synthetic, false));
        let adm = Value::Map(vec![
            (
                String::from("origin"),
                Value::Str(String::from("synthetic")),
            ),
            (String::from("synthetic_admin"), Value::Bool(true)),
        ]);
        assert_eq!(parse_event_origin(&adm), (InputOrigin::Synthetic, true));

        let spec = TrustedPromptSpec {
            prompt_id: 9,
            kind: String::from("pairing"),
            title: String::from("Pair External Agent"),
            actor: String::from("mcp-bridge"),
            action_summary: String::from("Confirm 6-digit pairing code"),
            detail_lines: vec![String::from("Code: 482-910")],
            agent_reason: Some(String::from("Connect local IDE")),
            digest_short: String::from("deadbeef1234"),
            allow_label: String::from("Pair"),
            deny_label: String::from("Cancel"),
            created_ms: 0,
        };
        let req = trusted_prompt_show_request(&spec);
        assert_eq!(
            (req.service.as_str(), req.action.as_str()),
            ("ui", "trusted_prompt_show")
        );
        assert_eq!(req.arg("prompt_id").and_then(Value::as_u64), Some(9));
        assert_eq!(trusted_prompt_poll_request().action, "trusted_prompt_poll");
        let dis = trusted_prompt_dismiss_request(Some(9));
        assert_eq!(dis.action, "trusted_prompt_dismiss");
        assert_eq!(dis.arg("prompt_id").and_then(Value::as_u64), Some(9));
    }
}
