// SPDX-License-Identifier: Apache-2.0
//! Supervisor launcher for the internal RusticOS Copilot (`/bin/assistant.elf`).
//!
//! Reads persisted endpoint (`/etc/assistant/endpoint.txt`) and optional persisted
//! model configuration (`/etc/assistant/model.txt` or `/etc/assistant/config`), opens a
//! bounded-TTL `internal_assistant` `AgentSession` before process start, binds default-deny
//! agent egress restricted strictly to the configured HTTPS host/port (failing closed when
//! unconfigured), and issues finite-TTL least-privilege `ADR-0002` grants with zero raw
//! `keyring` access.

use alloc::{format, string::String, vec::Vec};

use rustic_sdk::{rbus::Value, runtime};

use super::assistant_policy::{
    ASSISTANT_MAX_TTL_TICKS, AssistantEgressTarget, EDITION_CONF_PATH, assistant_grants,
    build_pid_deny_egress_request, build_session_egress_policy_request, build_session_open_request,
    build_session_stop_request, compute_assistant_grant_expires_tick,
    edition_conf_disables_assistant, parse_assistant_endpoint_egress,
};
use super::launchers::spawn_bound_launcher_elf_with_session;
use super::{LauncherSpec, PendingRBusChild, RBusStack, TrackedJob, VfsStack};

/// Pre-start broker session binding executed before issuing grants or starting `/bin/assistant.elf`.
pub(super) struct AssistantSessionSetup<'a> {
    pub(super) egress: Option<&'a AssistantEgressTarget>,
}

impl AssistantSessionSetup<'_> {
    /// Opens the bounded-TTL `internal_assistant` session and enforces default-deny egress
    /// before grants are issued or `abi::START` runs.
    ///
    /// Returns `Some((session_id, effective_grant_expires_tick))` on success, or `None` on any
    /// failure (cleaning up any partially opened session).
    pub(super) fn establish(&self, rbus: &mut RBusStack, child_pid: u64) -> Option<(u64, u64)> {
        let open_req = build_session_open_request(child_pid);
        let Ok(open_resp) = rbus.client.call(&open_req) else {
            return None;
        };
        if open_resp.status.is_err() {
            return None;
        }
        let session_id = open_resp
            .payload
            .get("session_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)?;
        let session_expires_tick = open_resp
            .payload
            .get("expires_tick")
            .and_then(Value::as_u64)?;

        let Some(grant_expires) =
            compute_assistant_grant_expires_tick(runtime::clock(), session_expires_tick)
        else {
            let _ = rbus
                .client
                .call(&build_session_stop_request(session_id, "invalid_ttl"));
            return None;
        };

        // Defense-in-depth: bind per-PID deny policy AND exact-host (or fail-closed deny) session
        // egress rule so the assistant NEVER inherits the global open allowlist.
        let pid_deny_ok = matches!(
            rbus.client.call(&build_pid_deny_egress_request(child_pid)),
            Ok(resp) if resp.status.is_ok()
        );
        let session_egress_ok = matches!(
            rbus.client
                .call(&build_session_egress_policy_request(session_id, self.egress)),
            Ok(resp) if resp.status.is_ok()
        );
        if !pid_deny_ok || !session_egress_ok {
            let _ = rbus.client.call(&build_session_stop_request(
                session_id,
                "egress_policy_setup_failed",
            ));
            return None;
        }

        Some((session_id, grant_expires))
    }

    pub(super) fn rollback(rbus: &mut RBusStack, session_id: u64) {
        let _ = rbus.client.call(&build_session_stop_request(
            session_id,
            "assistant_launch_aborted",
        ));
    }
}

fn is_safe_arg_token(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && !matches!(b, b'"' | b'\'' | b'\\'))
}

fn read_persisted_assistant_model(vfs: &mut VfsStack) -> Option<String> {
    for path in ["/etc/assistant/model.txt", "/etc/assistant/config"] {
        let Ok(raw) = vfs.client.read_to_vec(path) else {
            continue;
        };
        let Ok(text) = String::from_utf8(raw) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("model") && is_safe_arg_token(v) {
                    return Some(String::from(v.trim()));
                }
                continue;
            }
            if is_safe_arg_token(trimmed) {
                return Some(String::from(trimmed));
            }
        }
    }
    None
}

pub(super) fn launch_assistant_app(
    me: u64,
    vfs: &mut VfsStack,
    rbus: &mut RBusStack,
    jobs: &mut Vec<TrackedJob>,
    pending_rbus: &[PendingRBusChild],
) {
    if let Ok(raw) = vfs.client.read_to_vec(EDITION_CONF_PATH)
        && let Ok(text) = core::str::from_utf8(&raw)
        && edition_conf_disables_assistant(text)
    {
        super::desktop::notify_desktop_toast(
            rbus,
            "AI Assistant Disabled",
            "Disabled by /etc/sys/edition.conf",
        );
        return;
    }

    let configured_url = vfs
        .client
        .read_to_vec("/etc/assistant/endpoint.txt")
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|text| {
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#'))
                .map(String::from)
        });
    let egress_target = configured_url
        .as_deref()
        .and_then(parse_assistant_endpoint_egress);

    let url_for_args = configured_url
        .as_deref()
        .unwrap_or("https://fixture.rustic.test:443/v1/chat/completions");
    let ip_part = if url_for_args.contains(".rustic.test") || url_for_args.contains("10.0.2.2") {
        " ip=10.0.2.2"
    } else {
        ""
    };
    let model_part = read_persisted_assistant_model(vfs)
        .map(|m| format!(" model={m}"))
        .unwrap_or_default();
    let args =
        format!("win_x=64 win_y=52 win_w=680 win_h=460{ip_part}{model_part} url={url_for_args}");

    let grants = assistant_grants();
    let expires_tick = runtime::clock().saturating_add(ASSISTANT_MAX_TTL_TICKS);
    let session_setup = AssistantSessionSetup {
        egress: egress_target.as_ref(),
    };
    let _ = spawn_bound_launcher_elf_with_session(
        me,
        vfs,
        rbus,
        jobs,
        pending_rbus,
        LauncherSpec {
            elf_path: "/bin/assistant.elf",
            args: &args,
            grants: &grants,
            admin_rbus: false,
            expires_tick: Some(expires_tick),
        },
        None,
        Some(&session_setup),
    );
}
