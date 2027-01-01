// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` launch policy, bounded-TTL grant calculation, and default-deny egress
//! request builders for the internal RusticOS Copilot (`/bin/assistant.elf`).
//!
//! Separated from kernel-syscall process spawning so host unit tests in `rustic-supervisor`
//! verify every security invariant directly (`P1 #5`).

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::rbus::{ActionMask, CallRequest, ConfirmationPolicy, ResourceScope, Value};

/// Canonical agent session name registered with `rbus-broker` for the internal assistant.
pub(crate) const ASSISTANT_SESSION_NAME: &str = "rustic-assistant";
/// Canonical `AgentKind` label registered with `rbus-broker` for the internal assistant.
pub(crate) const ASSISTANT_SESSION_KIND: &str = "internal_assistant";
/// Mandatory bounded session TTL (8 hours in milliseconds).
pub(crate) const ASSISTANT_TTL_MS: u64 = 28_800_000;
/// Mandatory bounded grant TTL at 100 Hz (`8 * 3600 * 100 = 2_880_000` ticks).
pub(crate) const ASSISTANT_MAX_TTL_TICKS: u64 = 2_880_000;

/// Canonical VFS path for `/etc/sys/edition.conf`.
pub(crate) const EDITION_CONF_PATH: &str = "/etc/sys/edition.conf";

/// Returns `true` when `/etc/sys/edition.conf` explicitly disables the assistant
/// (`assistant=0` or `assistant=false`), refusing launch before opening an agent session.
pub(crate) fn edition_conf_disables_assistant(raw: &str) -> bool {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("assistant")
        {
            let val = v.trim();
            if val == "0" || val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("no") {
                return true;
            }
        }
    }
    false
}

/// Exact `(host, port)` HTTPS egress destination parsed from `/etc/assistant/endpoint.txt`,
/// with optional pinned IP for local QEMU `*.rustic.test` / `10.0.2.2` fixture endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AssistantEgressTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) pinned_ip: Option<String>,
}

/// Parses an explicit `https://<host>[:<port>][<path>]` endpoint into a strict non-wildcard
/// `(host, port)` target for default-deny agent session egress.
///
/// Returns `None` (fail closed) when empty, non-HTTPS (including `vsock://`), wildcarded,
/// or malformed.
pub(crate) fn parse_assistant_endpoint_egress(raw_url: &str) -> Option<AssistantEgressTarget> {
    let trimmed = raw_url.trim();
    let rest = trimmed.strip_prefix("https://")?;
    let authority = match rest.find('/') {
        Some(idx) => &rest[..idx],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (raw_host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            443
        } else {
            let p = tail.strip_prefix(':')?;
            let parsed = p.parse::<u16>().ok()?;
            if parsed == 0 {
                return None;
            }
            parsed
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed = p.parse::<u16>().ok()?;
        if parsed == 0 {
            return None;
        }
        (h, parsed)
    } else {
        (authority, 443)
    };

    let host = raw_host.trim();
    if host.is_empty()
        || host.len() > 255
        || host == "*"
        || host.contains('*')
        || host.contains('/')
        || host.contains('\\')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }

    let lower_host = host.to_ascii_lowercase();
    let pinned_ip = if lower_host.ends_with(".rustic.test") || lower_host == "10.0.2.2" {
        Some(String::from("10.0.2.2"))
    } else {
        None
    };

    Some(AssistantEgressTarget {
        host: lower_host,
        port,
        pinned_ip,
    })
}

/// Computes the mandatory finite `expires_tick` for every internal assistant capability grant,
/// strictly bounded by both `now_tick + ASSISTANT_MAX_TTL_TICKS` (8h at 100 Hz) and the live
/// `AgentSession`'s `session_expires_tick`.
///
/// Returns `None` (fail closed) if the session is already expired or overflows.
pub(crate) fn compute_assistant_grant_expires_tick(
    now_tick: u64,
    session_expires_tick: u64,
) -> Option<u64> {
    let max_deadline = now_tick.checked_add(ASSISTANT_MAX_TTL_TICKS)?;
    let effective = session_expires_tick.min(max_deadline);
    if effective <= now_tick {
        return None;
    }
    Some(effective)
}

/// Least-privilege `ADR-0002` capability grants issued to `/bin/assistant.elf`.
///
/// Security invariant: NEVER grants `service:keyring` (`READ` or otherwise). The assistant
/// relies exclusively on broker-side host-bound credential injection (`credential_inject`).
pub(crate) fn assistant_grants() -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            // Acting in another application's window always needs a human-approved ticket.
            ResourceScope::Service(String::from("ui")),
            ActionMask::EXEC,
            ConfirmationPolicy::Required,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("llm")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("agent")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("approval")),
            ActionMask::READ | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("mission")),
            ActionMask::READ | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("run")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::READ | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/work")),
            ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::Required,
        ),
    ]
}

/// Builds the `agent.session_open` call binding `child_pid` to a bounded-TTL
/// `internal_assistant` session before the process executes its first instruction.
pub(crate) fn build_session_open_request(child_pid: u64) -> CallRequest {
    CallRequest {
        service: String::from("agent"),
        action: String::from("session_open"),
        resource: String::from("service:agent"),
        args: vec![
            (
                String::from("name"),
                Value::Str(String::from(ASSISTANT_SESSION_NAME)),
            ),
            (
                String::from("kind"),
                Value::Str(String::from(ASSISTANT_SESSION_KIND)),
            ),
            (String::from("subject_pid"), Value::U64(child_pid)),
            (String::from("ttl_ms"), Value::U64(ASSISTANT_TTL_MS)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds the `agent.session_stop` rollback request used if launch fails after opening a session.
pub(crate) fn build_session_stop_request(session_id: u64, reason: &str) -> CallRequest {
    CallRequest {
        service: String::from("agent"),
        action: String::from("session_stop"),
        resource: String::from("service:agent"),
        args: vec![
            (String::from("session_id"), Value::U64(session_id)),
            (String::from("reason"), Value::Str(String::from(reason))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds the per-PID defense-in-depth `deny` firewall rule for the assistant process.
pub(crate) fn build_pid_deny_egress_request(child_pid: u64) -> CallRequest {
    CallRequest {
        service: String::from("net"),
        action: String::from("set_app_policy"),
        resource: String::from("service:net"),
        args: vec![
            (String::from("target"), Value::Str(format!("{child_pid}"))),
            (String::from("policy"), Value::Str(String::from("deny"))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Builds the session-scoped default-deny egress policy for `session_id`:
/// - `Some(target)` -> `allow_host` strictly for that exact `(host, port)`
/// - `None` -> `deny` (fail closed when no HTTPS endpoint is configured)
pub(crate) fn build_session_egress_policy_request(
    session_id: u64,
    target: Option<&AssistantEgressTarget>,
) -> CallRequest {
    let mut args = vec![(
        String::from("target"),
        Value::Str(format!("session:{session_id}")),
    )];
    if let Some(ep) = target {
        args.push((
            String::from("policy"),
            Value::Str(String::from("allow_host")),
        ));
        args.push((String::from("host"), Value::Str(ep.host.clone())));
        args.push((String::from("port"), Value::U64(u64::from(ep.port))));
        if let Some(ref ip) = ep.pinned_ip {
            args.push((String::from("ip"), Value::Str(ip.clone())));
        }
    } else {
        args.push((String::from("policy"), Value::Str(String::from("deny"))));
    }
    CallRequest {
        service: String::from("net"),
        action: String::from("set_app_policy"),
        resource: String::from("service:net"),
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
    fn assistant_grants_never_include_keyring_access() {
        let grants = assistant_grants();
        assert!(
            !grants
                .iter()
                .any(|(scope, _, _)| matches!(scope, ResourceScope::Service(s) if s == "keyring")),
            "internal assistant must NEVER receive a service:keyring grant"
        );
        // Workspace writes must still require human confirmation.
        let work_write = grants.iter().find(|(scope, actions, _)| {
            matches!(scope, ResourceScope::Workspace(p) if p == "/work")
                && actions.contains(ActionMask::WRITE)
        });
        assert!(matches!(
            work_write,
            Some((_, _, ConfirmationPolicy::Required))
        ));
        // ToolCall::EditorOpen requires service:sys READ|WRITE.
        let sys_grant = grants
            .iter()
            .find(|(scope, _, _)| matches!(scope, ResourceScope::Service(s) if s == "sys"));
        assert!(matches!(
            sys_grant,
            Some((_, mask, ConfirmationPolicy::None))
                if mask.contains(ActionMask::READ | ActionMask::WRITE)
        ));
    }

    #[test]
    fn assistant_grant_ttl_is_strictly_bounded_to_8h_and_session_expiry() {
        assert_eq!(ASSISTANT_TTL_MS, 28_800_000);
        assert_eq!(ASSISTANT_MAX_TTL_TICKS, 2_880_000);

        // Caps at 8h (2_880_000 ticks at 100 Hz) even if session_expires_tick is larger.
        assert_eq!(
            compute_assistant_grant_expires_tick(1_000, 1_000 + 28_800_000),
            Some(1_000 + 2_880_000)
        );
        // Caps at shorter policy session_expires_tick when smaller than 8h.
        assert_eq!(
            compute_assistant_grant_expires_tick(1_000, 361_000),
            Some(361_000)
        );
        // Fails closed when session is already expired at or before now_tick.
        assert_eq!(compute_assistant_grant_expires_tick(1_000, 1_000), None);
        assert_eq!(compute_assistant_grant_expires_tick(1_000, 999), None);
    }

    #[test]
    fn endpoint_egress_parser_allows_exact_https_host_port_and_fails_closed_otherwise() {
        assert_eq!(
            parse_assistant_endpoint_egress("https://api.openai.com/v1/chat/completions"),
            Some(AssistantEgressTarget {
                host: String::from("api.openai.com"),
                port: 443,
                pinned_ip: None,
            })
        );
        assert_eq!(
            parse_assistant_endpoint_egress("https://Fixture.Rustic.Test:8443/v1/chat/completions"),
            Some(AssistantEgressTarget {
                host: String::from("fixture.rustic.test"),
                port: 8443,
                pinned_ip: Some(String::from("10.0.2.2")),
            })
        );
        assert_eq!(
            parse_assistant_endpoint_egress("https://[::1]:8443/v1/chat/completions"),
            Some(AssistantEgressTarget {
                host: String::from("::1"),
                port: 8443,
                pinned_ip: None,
            })
        );

        // Must fail closed on empty, non-HTTPS, vsock, wildcards, userinfo, or port 0.
        assert_eq!(parse_assistant_endpoint_egress(""), None);
        assert_eq!(parse_assistant_endpoint_egress("vsock://local"), None);
        assert_eq!(
            parse_assistant_endpoint_egress("http://api.openai.com/v1"),
            None
        );
        assert_eq!(
            parse_assistant_endpoint_egress("https://*.openai.com/v1"),
            None
        );
        assert_eq!(
            parse_assistant_endpoint_egress("https://api.openai.com:0/v1"),
            None
        );
        assert_eq!(
            parse_assistant_endpoint_egress("https://user@api.openai.com/v1"),
            None
        );
    }

    #[test]
    fn session_open_and_default_deny_egress_requests_match_broker_contract() {
        let open_req = build_session_open_request(42);
        assert_eq!(
            (open_req.service.as_str(), open_req.action.as_str()),
            ("agent", "session_open")
        );
        assert_eq!(
            open_req.arg("name").and_then(Value::as_str),
            Some("rustic-assistant")
        );
        assert_eq!(
            open_req.arg("kind").and_then(Value::as_str),
            Some("internal_assistant")
        );
        assert_eq!(
            open_req.arg("subject_pid").and_then(Value::as_u64),
            Some(42)
        );
        assert_eq!(
            open_req.arg("ttl_ms").and_then(Value::as_u64),
            Some(28_800_000)
        );

        let ep = AssistantEgressTarget {
            host: String::from("api.openai.com"),
            port: 443,
            pinned_ip: None,
        };
        let allow_req = build_session_egress_policy_request(7, Some(&ep));
        assert_eq!(
            allow_req.arg("target").and_then(Value::as_str),
            Some("session:7")
        );
        assert_eq!(
            allow_req.arg("policy").and_then(Value::as_str),
            Some("allow_host")
        );
        assert_eq!(
            allow_req.arg("host").and_then(Value::as_str),
            Some("api.openai.com")
        );
        assert_eq!(allow_req.arg("port").and_then(Value::as_u64), Some(443));
        assert!(allow_req.arg("ip").is_none());

        let pinned_ep = AssistantEgressTarget {
            host: String::from("fixture.rustic.test"),
            port: 8443,
            pinned_ip: Some(String::from("10.0.2.2")),
        };
        let pinned_req = build_session_egress_policy_request(7, Some(&pinned_ep));
        assert_eq!(
            pinned_req.arg("ip").and_then(Value::as_str),
            Some("10.0.2.2")
        );

        // Missing configured endpoint MUST fail closed with explicit `deny`.
        let deny_req = build_session_egress_policy_request(7, None);
        assert_eq!(
            deny_req.arg("target").and_then(Value::as_str),
            Some("session:7")
        );
        assert_eq!(deny_req.arg("policy").and_then(Value::as_str), Some("deny"));
        assert!(deny_req.arg("host").is_none());

        let pid_deny = build_pid_deny_egress_request(42);
        assert_eq!(pid_deny.arg("target").and_then(Value::as_str), Some("42"));
        assert_eq!(pid_deny.arg("policy").and_then(Value::as_str), Some("deny"));

        let stop_req = build_session_stop_request(7, "assistant_launch_aborted");
        assert_eq!(
            (stop_req.service.as_str(), stop_req.action.as_str()),
            ("agent", "session_stop")
        );
        assert_eq!(stop_req.arg("session_id").and_then(Value::as_u64), Some(7));
    }

    #[test]
    fn edition_conf_assistant_zero_refuses_launch() {
        assert_eq!(EDITION_CONF_PATH, "/etc/sys/edition.conf");
        assert!(edition_conf_disables_assistant(
            "format=rustic-edition-v1\nprofile=desktop\nassistant=0\n"
        ));
        assert!(edition_conf_disables_assistant(
            "# clean desktop\nassistant = false\n"
        ));
        assert!(!edition_conf_disables_assistant(
            "format=rustic-edition-v1\nprofile=intelligence\nassistant=1\n"
        ));
        assert!(!edition_conf_disables_assistant(""));
    }
}
