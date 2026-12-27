// SPDX-License-Identifier: Apache-2.0
//! Supervisor launcher for the internal RusticOS Copilot (`/bin/assistant.elf`).
//!
//! Reads persisted endpoint (`/etc/assistant/endpoint.txt`) and optional persisted
//! model configuration (`/etc/assistant/model.txt` or `/etc/assistant/config`), and
//! binds the least-privilege `ADR-0002` grants required for the 20-tool agent catalog.

use alloc::{format, string::String, vec::Vec};

use rustic_sdk::rbus::{ActionMask, ConfirmationPolicy, ResourceScope};

use super::launchers::spawn_launcher_elf;
use super::{LauncherSpec, PendingRBusChild, RBusStack, TrackedJob, VfsStack};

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
    let url = vfs
        .client
        .read_to_vec("/etc/assistant/endpoint.txt")
        .ok()
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|text| {
            text.lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| String::from("https://fixture.rustic.test:443/v1/chat/completions"));
    let ip_part = if url.contains(".rustic.test") || url.contains("10.0.2.2") {
        " ip=10.0.2.2"
    } else {
        ""
    };
    let model_part = read_persisted_assistant_model(vfs)
        .map(|m| format!(" model={m}"))
        .unwrap_or_default();
    let args = format!("win_x=64 win_y=52 win_w=680 win_h=460{ip_part}{model_part} url={url}");
    let grants = [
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
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("keyring")),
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
    ];
    spawn_launcher_elf(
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
        },
    );
}
